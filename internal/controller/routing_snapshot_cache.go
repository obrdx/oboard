package controller

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/OboardProject/oboard/internal/core"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/store"
)

// accessPair identifies one authorized (inbound, user, path) triple. A zero
// pathID is a direct inbound binding; a positive one is a proxy-path binding.
type accessPair struct{ inboundID, userID, pathID int64 }

// routingSnapshotTTL bounds how long a snapshot is reused for time-driven
// authorization state (binding windows, exception expiry). Mutations rebuild
// synchronously through the store-level routing revision; the TTL only covers
// changes that happen by time passing, so connection-audit and presence hot
// paths never rebuild the full routing snapshot per batch or delta.
const routingSnapshotTTL = 60 * time.Second

// routingSnapshot is an immutable, revision-keyed cache entry combining the
// full routing configuration, the effective access snapshot, and the ID maps
// the audit hot paths previously rebuilt on every batch.
type routingSnapshot struct {
	billingMu sync.Mutex
	billing   *billingProjection
	revision  uint64
	builtAt   time.Time
	data      store.FullRoutingConfig
	snapshot  *core.EffectiveAccessSnapshot

	// Only the lookups the Agent report paths actually use are indexed. Every
	// entry here is a value copy of a routing row, so an index nobody reads is
	// pure rebuild cost on each routing revision.
	usersByID     map[int64]model.User
	inboundsByID  map[int64]model.Inbound
	pathsByID     map[int64]model.ProxyPath
	devicesByHash map[string]model.UserDevice

	// allowedOnce guards the authorized-pair index. Every Agent report path
	// needs the same set, so it is built once per snapshot instead of once per
	// batch. The entry is immutable and revision-keyed, so the result stays
	// valid for the snapshot's whole lifetime.
	allowedOnce  sync.Once
	allowedPairs map[accessPair]struct{}

	// nodeFingerprintOnce guards the per-node rendering digests. They are the
	// same for every user in this revision, so they are built once and shared
	// instead of per subscription pull.
	nodeFingerprintOnce sync.Once
	nodeFingerprints    map[string]string

	// projectionOnce guards the inputs every per-server runtime-user projection
	// needs. They are server-independent, so a fleet poll cycle derives them
	// once per revision instead of once per server.
	projectionOnce sync.Once
	projection     runtimeProjectionInputs

	// accountingOnce caches proxy-path accounting location answers once per
	// routing revision so activity/presence/audit hot loops stay O(1).
	accountingOnce  sync.Once
	accountingIndex routingAccountingIndex

	// derivedPortForwardsOnce caches proxy-path-derived port forwards once per
	// routing revision so agent port-forward reports stay O(1) instead of
	// scanning 4 tables per item.
	derivedPortForwardsOnce sync.Once
	derivedPortForwardsMap  map[int64]model.PortForward
	derivedPortForwardsErr  error

	// subscriptionAccessOnce caches the saved-assignment access snapshot for
	// subscription publication once per routing revision.
	subscriptionAccessOnce sync.Once
	subscriptionAccessSnap *core.EffectiveAccessSnapshot
}

type routingAccountingIndex struct {
	requiresPathID map[int64]bool
	pathServers    map[int64]map[int64]bool
}

func (idx routingAccountingIndex) isPathLocation(serverID, pathID int64) bool {
	servers := idx.pathServers[pathID]
	return servers != nil && servers[serverID]
}

func (r *routingSnapshot) derivedPortForwards() (map[int64]model.PortForward, error) {
	r.derivedPortForwardsOnce.Do(func() {
		derived, err := core.DerivedPortForwardsFromProxyPaths(r.data.ProxyPaths, r.data.ProxyPathSteps, r.data.Servers, r.data.Inbounds)
		if err != nil {
			r.derivedPortForwardsErr = err
			return
		}
		byID := make(map[int64]model.PortForward, len(derived))
		for _, item := range derived {
			byID[item.ID] = item
		}
		r.derivedPortForwardsMap = byID
	})
	return r.derivedPortForwardsMap, r.derivedPortForwardsErr
}

func (r *routingSnapshot) subscriptionAccessSnapshot() *core.EffectiveAccessSnapshot {
	r.subscriptionAccessOnce.Do(func() {
		data := r.data
		data.ActivePlanNodes = data.SubscriptionPlanNodes
		data.PlanBindings = data.SubscriptionPlanBindings
		r.subscriptionAccessSnap = snapshotAt(data, r.builtAt)
	})
	return r.subscriptionAccessSnap
}

func (r *routingSnapshot) accountingLookup() routingAccountingIndex {
	r.accountingOnce.Do(func() {
		idx := routingAccountingIndex{
			requiresPathID: make(map[int64]bool, len(r.data.Inbounds)),
			pathServers:    make(map[int64]map[int64]bool, len(r.data.ProxyPaths)),
		}
		for _, inbound := range r.data.Inbounds {
			if core.ProxyPathRequiresAccountingPathID(inbound.ID, r.data.ProxyPaths, r.data.ProxyPathSteps, r.data.Inbounds) {
				idx.requiresPathID[inbound.ID] = true
			}
		}
		for _, path := range r.data.ProxyPaths {
			var servers map[int64]bool
			for _, server := range r.data.Servers {
				if core.IsProxyPathAccountingLocation(server.ID, path.InboundID, path.ID, r.data.ProxyPaths, r.data.ProxyPathSteps, r.data.Inbounds) {
					if servers == nil {
						servers = make(map[int64]bool, 2)
					}
					servers[server.ID] = true
				}
			}
			if servers != nil {
				idx.pathServers[path.ID] = servers
			}
		}
		r.accountingIndex = idx
	})
	return r.accountingIndex
}

// runtimeProjectionInputs is the server-independent part of a runtime-user
// projection: display-resolved proxy paths plus the effective access bindings
// and per-user limit policies.
type runtimeProjectionInputs struct {
	proxyPaths      []model.ProxyPath
	inboundBindings []model.InboundUser
	pathBindings    []model.ProxyPathUser
	userPolicies    map[int64]core.UserLimitPolicy
}

// runtimeProjectionInputs derives the shared projection inputs on first use.
//
// Every one of these used to be recomputed per server inside the package build:
// ResolveProxyPathNames rebuilt three lookup maps and the whole path slice, and
// the binding/policy derivations walked the effective access snapshot again. On
// a fleet poll cycle that is the same answer computed once per server.
func (r *routingSnapshot) runtimeProjectionInputs() runtimeProjectionInputs {
	r.projectionOnce.Do(func() {
		r.projection = runtimeProjectionInputs{
			proxyPaths: core.ResolveProxyPathNames(r.data.ProxyPaths, r.data.ProxyPathSteps, r.data.Servers, r.data.Inbounds, r.data.ExternalOutbounds),
			// The snapshot's access view is already time-effective for this
			// revision; rebuilding it per server produced the same bindings.
			inboundBindings: r.snapshot.InboundUserBindings(),
			pathBindings:    r.snapshot.ProxyPathUserBindings(),
			userPolicies:    r.snapshot.UserLimitPolicyMap(),
		}
	})
	return r.projection
}

// allowedAccessPairs returns the authorized (inbound, user, path) triples for
// this snapshot, building the index on first use.
func (r *routingSnapshot) allowedAccessPairs() map[accessPair]struct{} {
	r.allowedOnce.Do(func() {
		bindings := r.snapshot.InboundUserBindings()
		pathBindings := r.snapshot.ProxyPathUserBindings()
		pairs := make(map[accessPair]struct{}, len(bindings)+len(pathBindings))
		for _, binding := range bindings {
			if binding.Enabled {
				pairs[accessPair{inboundID: binding.InboundID, userID: binding.UserID}] = struct{}{}
			}
		}
		for _, binding := range pathBindings {
			if binding.Enabled {
				pairs[accessPair{inboundID: binding.InboundID, userID: binding.UserID, pathID: binding.ProxyPathID}] = struct{}{}
			}
		}
		r.allowedPairs = pairs
	})
	return r.allowedPairs
}

type routingSnapshotBuild struct {
	done  chan struct{}
	entry *routingSnapshot
	err   error
}

// routingSnapshot returns the current immutable routing snapshot, rebuilding
// it only when the store revision changed or the entry aged past
// routingSnapshotTTL. The database revision is authoritative: any routing
// mutation bumps it in the same transaction as the write.
//
// Concurrent misses coalesce into one build that runs outside the management
// lock so Agent traffic reports that already hold a fresh snapshot are not
// blocked by a slow rebuild.
//
// A waiter that joined a build which finished against an older revision does
// not receive that entry: it rebuilds instead, so a caller never observes
// authorization state the database has already replaced.
func (s *Server) routingSnapshot(ctx context.Context) (*routingSnapshot, error) {
	for attempt := 0; attempt < 3; attempt++ {
		entry, err := s.routingSnapshotOnce(ctx)
		if errors.Is(err, errRoutingSnapshotStaleJoin) {
			continue
		}
		return entry, err
	}
	return nil, errRoutingSnapshotChanged
}

func (s *Server) routingSnapshotOnce(ctx context.Context) (*routingSnapshot, error) {
	revision, err := s.store.RoutingCacheRevision(ctx)
	if err != nil {
		return nil, err
	}
	if current := s.routingSnapshotCache.Load(); current != nil && current.revision == revision && time.Since(current.builtAt) < routingSnapshotTTL {
		return current, nil
	}

	s.routingSnapshotMu.Lock()
	if current := s.routingSnapshotCache.Load(); current != nil && current.revision == revision && time.Since(current.builtAt) < routingSnapshotTTL {
		s.routingSnapshotMu.Unlock()
		return current, nil
	}
	if build := s.routingSnapshotInflight; build != nil {
		s.routingSnapshotMu.Unlock()
		select {
		case <-build.done:
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			canceled := errors.Is(build.err, context.Canceled) || errors.Is(build.err, context.DeadlineExceeded)
			if canceled || (build.err == nil && (build.entry == nil || build.entry.revision < revision)) {
				// The builder clears this before waking waiters; drop a
				// finished build defensively so the retry cannot rejoin it.
				s.routingSnapshotMu.Lock()
				if s.routingSnapshotInflight == build {
					s.routingSnapshotInflight = nil
				}
				s.routingSnapshotMu.Unlock()
				return nil, errRoutingSnapshotStaleJoin
			}
			return build.entry, build.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	build := &routingSnapshotBuild{done: make(chan struct{})}
	s.routingSnapshotInflight = build
	s.routingSnapshotMu.Unlock()

	entry, buildErr := s.buildRoutingSnapshotLocked(ctx, revision)
	s.routingSnapshotMu.Lock()
	if buildErr == nil {
		if current := s.routingSnapshotCache.Load(); current == nil || current.revision <= entry.revision {
			s.routingSnapshotCache.Store(entry)
		} else {
			entry = current
		}
	}
	build.entry = entry
	build.err = buildErr
	s.routingSnapshotInflight = nil
	close(build.done)
	s.routingSnapshotMu.Unlock()
	return entry, buildErr
}

var (
	// errRoutingSnapshotChanged is terminal: routing kept changing for every
	// bounded attempt, so no snapshot can be certified against one revision.
	errRoutingSnapshotChanged = errors.New("routing configuration changed during snapshot construction; retry")
	// errRoutingSnapshotStaleJoin is internal: a coalesced waiter found the
	// build it joined obsolete or canceled by its initiating request.
	errRoutingSnapshotStaleJoin = errors.New("joined routing snapshot build is obsolete or canceled")
)

func (s *Server) buildRoutingSnapshotLocked(ctx context.Context, revision uint64) (*routingSnapshot, error) {
	// Read revision and all routing tables inside a single read-only SQLite
	// WAL transaction so MVCC snapshot isolation returns a consistent view on
	// the first attempt without failing under concurrent writes.
	var entry *routingSnapshot
	err := s.store.WithReadSnapshot(ctx, func(txCtx context.Context) error {
		snapRevision, err := s.store.RoutingCacheRevision(txCtx)
		if err != nil {
			return err
		}
		built, err := s.readRoutingSnapshot(txCtx, snapRevision)
		if err != nil {
			return err
		}
		entry = built
		return nil
	})
	if err != nil {
		return nil, err
	}
	return entry, nil
}

func loadConsistentRoutingSnapshot(ctx context.Context, revision uint64, readRevision func(context.Context) (uint64, error), read func(context.Context, uint64) (*routingSnapshot, error)) (*routingSnapshot, error) {
	for attempt := 0; attempt < 6; attempt++ {
		entry, err := read(ctx, revision)
		if err != nil {
			return nil, err
		}
		current, err := readRevision(ctx)
		if err != nil {
			return nil, err
		}
		if current == revision {
			return entry, nil
		}
		revision = current
		if attempt < 5 {
			delay := time.Duration(attempt+1) * 5 * time.Millisecond
			timer := time.NewTimer(delay)
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-timer.C:
			}
		}
	}
	return nil, errRoutingSnapshotChanged
}

func (s *Server) readRoutingSnapshot(ctx context.Context, revision uint64) (*routingSnapshot, error) {
	data, err := s.store.FullRoutingConfigData(ctx)
	if err != nil {
		return nil, err
	}
	data, err = s.loadProxyCredentialData(ctx, data)
	if err != nil {
		return nil, err
	}
	snap, err := s.buildAccessSnapshot(ctx, data)
	if err != nil {
		return nil, err
	}
	return buildRoutingSnapshot(revision, data, snap), nil
}

// invalidateRoutingSnapshot drops the cached entry so the next use rebuilds
// from the database even before the revision changes.
func (s *Server) invalidateRoutingSnapshot() {
	s.routingSnapshotCache.Store(nil)
}

func buildRoutingSnapshot(revision uint64, data store.FullRoutingConfig, snap *core.EffectiveAccessSnapshot) *routingSnapshot {
	entry := &routingSnapshot{
		revision:      revision,
		builtAt:       time.Now(),
		data:          data,
		snapshot:      snap,
		usersByID:     make(map[int64]model.User, len(data.Users)),
		inboundsByID:  make(map[int64]model.Inbound, len(data.Inbounds)),
		pathsByID:     make(map[int64]model.ProxyPath, len(data.ProxyPaths)),
		devicesByHash: make(map[string]model.UserDevice, len(data.UserDevices)),
	}
	for _, item := range data.Users {
		entry.usersByID[item.ID] = item
	}
	for _, item := range data.Inbounds {
		entry.inboundsByID[item.ID] = item
	}
	for _, item := range data.ProxyPaths {
		entry.pathsByID[item.ID] = item
	}
	for _, item := range data.UserDevices {
		entry.devicesByHash[item.DeviceIDHash] = item
	}
	return entry
}
