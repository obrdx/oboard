package controller

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/OboardProject/oboard/internal/core"
	"github.com/OboardProject/oboard/internal/model"
	"github.com/OboardProject/oboard/internal/store"
)

// subscriptionPublicationTTL bounds how long a published body is kept. The key
// already contains every input, so the TTL is memory hygiene rather than
// correctness: an entry nobody asks for again should not be held forever.
const subscriptionPublicationTTL = 5 * time.Minute

// subscriptionPublicationCapacity bounds the number of retained bodies. A pull
// that misses simply rebuilds, so the cap trades a rebuild for a memory bound.
const subscriptionPublicationCapacity = 512

// subscriptionPublicationMaxBytes caps total retained subscription body bytes
// in memory across all cached entries.
const subscriptionPublicationMaxBytes = 16 << 20
const subscriptionPublicationMaxEntryBytes = 4 << 20

// subscriptionPublication is one rendered subscription: the body a client
// receives before optional age encryption, plus the revision and ETag derived
// from it.
type subscriptionPublication struct {
	revision string
	etag     string
	body     string
	builtAt  time.Time
	lastUsed uint64
}

// subscriptionPublicationInputs is everything a rendered body depends on that
// is not already covered by the routing revision.
//
// The key is the inputs themselves, not a watermark: a value that changes
// changes the key, so there is no table anyone can forget to invalidate on.
// That matters more here than anywhere else in the panel, because serving a
// stale subscription means handing a client the authorization state of a
// moment that has passed.
type subscriptionPublicationInputs struct {
	// NodeFingerprints is what each of this user's nodes is rendered from.
	// Keying on it rather than the global routing revision is what makes a
	// change reach the users it concerns: editing one inbound used to
	// invalidate every published body in the fleet.
	NodeFingerprints map[string]string `json:"node_fingerprints"`
	UserID           int64             `json:"user_id"`
	UserUpdatedAt    string            `json:"user_updated_at"`
	ProfileID        int64             `json:"profile_id"`
	ProfileRevision  string            `json:"profile_revision"`
	Format           string            `json:"format"`
	RequestedFormat  string            `json:"requested_format"`
	AutoFormat       bool              `json:"auto_format"`
	UserAgent        string            `json:"user_agent"`
	Query            string            `json:"query"`
	TemplateDigest   string            `json:"template_digest"`
	AlwaysDomain     bool              `json:"always_domain"`
	EffectiveNodes   map[string]bool   `json:"effective_nodes"`
	EffectiveGroups  map[string]string `json:"effective_groups"`
	NodeNames        map[string]string `json:"node_names"`
	PlanNodeNames    map[string]string `json:"plan_node_names"`
	OrderPositions   map[string]int    `json:"order_positions"`
	OrderPolicy      string            `json:"order_policy"`
	SSHHostKeys      map[int64]string  `json:"ssh_host_keys"`
	Credentials      map[string]string `json:"credentials"`
	AgeRecipient     string            `json:"age_recipient"`
	AgeEncrypted     bool              `json:"age_encrypted"`
	WorkspaceDigest  string            `json:"workspace_digest,omitempty"`
}

// subscriptionNodeServerIDs is every server that renders part of these nodes.
func subscriptionNodeServerIDs(nodes map[string]bool, data store.FullRoutingConfig) map[int64]bool {
	inboundServer := make(map[int64]int64, len(data.Inbounds))
	for _, inbound := range data.Inbounds {
		inboundServer[inbound.ID] = inbound.ServerID
	}
	pathRoot := make(map[int64]int64, len(data.ProxyPaths))
	for _, path := range data.ProxyPaths {
		pathRoot[path.ID] = path.InboundID
	}
	out := map[int64]bool{}
	for key, granted := range nodes {
		if !granted {
			continue
		}
		nodeType, nodeID, ok := core.ParseNodeKey(key)
		if !ok {
			continue
		}
		switch nodeType {
		case model.AssignableNodeInbound:
			out[inboundServer[nodeID]] = true
		case model.AssignableNodeProxyPath:
			out[inboundServer[pathRoot[nodeID]]] = true
			for _, step := range data.ProxyPathSteps {
				if step.PathID != nodeID {
					continue
				}
				if step.ServerID != nil {
					out[*step.ServerID] = true
				}
				if step.InboundID != nil {
					out[inboundServer[*step.InboundID]] = true
				}
			}
		}
	}
	delete(out, 0)
	return out
}

// subscriptionCredentialFingerprint identifies the rendered user's credential
// material without keeping any of it: the body embeds these secrets, so a
// rotation has to produce a different key.
func subscriptionCredentialFingerprint(sessionSecret string, user model.User) map[string]string {
	sum := sha256.Sum256([]byte("oboard-subscription-credentials-v1\x00" + sessionSecret + "\x00" + user.ProxyUUID + "\x00" + user.ProxyPassword + "\x00" + user.SubscriptionToken))
	out := map[string]string{"proxy": hex.EncodeToString(sum[:])}
	for _, credential := range user.ProxyCredentials {
		material := sha256.Sum256([]byte(credential.Username + "\x00" + credential.Password + "\x00" + credential.UUID))
		out[credential.ID] = hex.EncodeToString(material[:])
	}
	return out
}

func (i subscriptionPublicationInputs) key() string {
	encoded, err := json.Marshal(i)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

// subscriptionPublicationCache keeps rendered bodies keyed by their inputs.
type subscriptionPublicationCache struct {
	mu         sync.Mutex
	entries    map[string]subscriptionPublication
	totalBytes int
	accessSeq  uint64
}

func newSubscriptionPublicationCache() *subscriptionPublicationCache {
	return &subscriptionPublicationCache{entries: map[string]subscriptionPublication{}}
}

func (c *subscriptionPublicationCache) load(key string, now time.Time) (subscriptionPublication, bool) {
	if c == nil || key == "" {
		return subscriptionPublication{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	entry, ok := c.entries[key]
	if !ok {
		return subscriptionPublication{}, false
	}
	if now.Sub(entry.builtAt) > subscriptionPublicationTTL {
		c.totalBytes -= len(entry.body)
		delete(c.entries, key)
		return subscriptionPublication{}, false
	}
	c.accessSeq++
	entry.lastUsed = c.accessSeq
	c.entries[key] = entry
	return entry, true
}

func (c *subscriptionPublicationCache) store(key string, entry subscriptionPublication, now time.Time) {
	if c == nil || key == "" {
		return
	}
	entryBytes := len(entry.body)
	if entryBytes > subscriptionPublicationMaxEntryBytes {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if old, ok := c.entries[key]; ok {
		c.totalBytes -= len(old.body)
		delete(c.entries, key)
	}
	if len(c.entries) >= subscriptionPublicationCapacity || c.totalBytes+entryBytes > subscriptionPublicationMaxBytes {
		for existing, value := range c.entries {
			if now.Sub(value.builtAt) > subscriptionPublicationTTL {
				c.totalBytes -= len(value.body)
				delete(c.entries, existing)
			}
		}
	}
	for len(c.entries) > 0 && (len(c.entries) >= subscriptionPublicationCapacity || c.totalBytes+entryBytes > subscriptionPublicationMaxBytes) {
		var oldestKey string
		oldestSeq := ^uint64(0)
		for existing, value := range c.entries {
			if value.lastUsed < oldestSeq {
				oldestKey, oldestSeq = existing, value.lastUsed
			}
		}
		if oldestKey == "" {
			break
		}
		c.totalBytes -= len(c.entries[oldestKey].body)
		delete(c.entries, oldestKey)
	}
	c.accessSeq++
	entry.builtAt = now
	entry.lastUsed = c.accessSeq
	c.entries[key] = entry
	c.totalBytes += entryBytes
}

// publishSubscription renders the body for these inputs, or reuses the one
// already published for them. The returned revision and ETag are derived from
// the body, so a reused publication answers a conditional request without
// rebuilding anything.
//
// Empty inputs mean "do not publish": the caller has a credential whose payload
// is spent by this request.
func (s *Server) publishSubscription(inputs subscriptionPublicationInputs, nodes []core.SubscriptionNode, format model.SubscriptionFormat, opts core.SubscriptionRenderOptions, profileID int64, ageRecipient any) (string, string, string, error) {
	return s.publishSubscriptionLazy(inputs, func() ([]core.SubscriptionNode, error) { return nodes, nil }, format, opts, profileID, ageRecipient)
}

func (s *Server) subscriptionWorkspaceDigest(ctx context.Context, userID int64) (string, bool) {
	if s == nil || s.store == nil || userID <= 0 {
		return "", false
	}
	groups, err := s.store.ListNodeGroups(ctx, userID)
	if err != nil {
		return "", false
	}
	nodes, err := s.store.ListImportedNodes(ctx, userID)
	if err != nil {
		return "", false
	}
	sort.Slice(groups, func(i, j int) bool { return groups[i].ID < groups[j].ID })
	sort.Slice(nodes, func(i, j int) bool { return nodes[i].ID < nodes[j].ID })
	hasher := sha256.New()
	_, _ = io.WriteString(hasher, "oboard-workspace-v1\x00")
	for _, group := range groups {
		_, _ = fmt.Fprintf(hasher, "g:%d|%s|%s|%d\n", group.ID, group.Kind, group.Name, group.UpdatedAt.UTC().UnixNano())
	}
	for _, node := range nodes {
		sourceID := int64(0)
		if node.SourceID != nil {
			sourceID = *node.SourceID
		}
		_, _ = fmt.Fprintf(hasher, "n:%d|%d|%d|%t|%s|%s|%s|%d\n", node.ID, node.GroupID, sourceID, node.Enabled, node.Name, node.Fingerprint, node.ConfigEncrypted, node.UpdatedAt.UTC().UnixNano())
	}
	return hex.EncodeToString(hasher.Sum(nil)), true
}

func (s *Server) publishSubscriptionLazy(inputs subscriptionPublicationInputs, buildNodes func() ([]core.SubscriptionNode, error), format model.SubscriptionFormat, opts core.SubscriptionRenderOptions, profileID int64, ageRecipient any) (string, string, string, error) {
	key := ""
	if inputs.UserID > 0 {
		cacheable := true
		if inputs.WorkspaceDigest == "" && s != nil && s.store != nil {
			if digest, ok := s.subscriptionWorkspaceDigest(context.Background(), inputs.UserID); ok {
				inputs.WorkspaceDigest = digest
			} else {
				cacheable = false
			}
		}
		if cacheable {
			key = inputs.key()
		}
	}
	now := time.Now()
	if entry, ok := s.subscriptionPublications.load(key, now); ok {
		s.subscriptionPublicationHits.Add(1)
		return entry.body, entry.revision, entry.etag, nil
	}
	nodes, err := buildNodes()
	if err != nil {
		return "", "", "", err
	}
	body, err := core.RenderSubscriptionNodesWithOptions(nodes, format, opts)
	if err != nil {
		return "", "", "", err
	}
	hasher := sha256.New()
	_, _ = io.WriteString(hasher, "oboard-subscription-v3\x00")
	_, _ = io.WriteString(hasher, strconv.FormatInt(profileID, 10))
	_, _ = io.WriteString(hasher, "\x00")
	_, _ = io.WriteString(hasher, string(format))
	_, _ = io.WriteString(hasher, "\x00")
	_, _ = io.WriteString(hasher, opts.TemplateDigest)
	_, _ = io.WriteString(hasher, "\x00")
	_, _ = io.WriteString(hasher, body)
	_, _ = io.WriteString(hasher, "\x00")
	_, _ = io.WriteString(hasher, fmt.Sprint(ageRecipient))
	digest := hasher.Sum(nil)
	revision := fmt.Sprintf("sub_%x", digest[:16])
	etag := fmt.Sprintf("W/%q", revision)
	s.subscriptionPublicationBuilds.Add(1)
	s.subscriptionPublications.store(key, subscriptionPublication{revision: revision, etag: etag, body: body}, now)
	return body, revision, etag, nil
}

// subscriptionNodeNameOverrides flattens the pointer map the presentation
// queries return so it can take part in the key.
func subscriptionNodeNameOverrides(overrides map[string]*string) map[string]string {
	out := make(map[string]string, len(overrides))
	for key, value := range overrides {
		if value != nil {
			out[key] = *value
		}
	}
	return out
}
