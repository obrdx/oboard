package controller

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/OboardProject/oboard/internal/auditrisk"
	"github.com/OboardProject/oboard/internal/store"
)

var auditRiskQueueConfig = coalescedQueueConfig{name: "evaluate audit risks user", workers: 1, size: 256, debounce: 2 * time.Second, minInterval: 15 * time.Second, maxRetry: 5 * time.Minute}

func newAuditRiskQueue(evaluate func(context.Context, int64) error) *coalescedQueue {
	return newCoalescedQueue(auditRiskQueueConfig, evaluate)
}

// Historical detail reports never supply business slices or trigger old scoring.
func (s *Server) evaluateConnectionAuditRisks(ctx context.Context, userID int64) error {
	if !s.auditSettingsState(ctx).Enabled {
		return nil
	}
	_, err := s.store.MarkAccountAuditDirty(ctx, userID)
	return err
}

// accountAuditEvaluationLag keeps the worker's 30-minute window behind the
// minute that just closed so staggered Agent flushes finish before evaluation
// without marking coverage incomplete on every minute boundary.
const accountAuditEvaluationLag = time.Minute

func auditEvaluationTime(now time.Time) time.Time {
	return now.UTC().Add(-accountAuditEvaluationLag)
}

func (s *Server) evaluateAccountAuditWork(ctx context.Context, now time.Time, after int64) (int64, error) {
	return s.evaluateAccountAuditWorkAt(ctx, now, now, after)
}

func (s *Server) evaluateAccountAuditWorkAt(ctx context.Context, evalNow, subNow time.Time, after int64) (int64, error) {
	if !s.auditSettingsState(ctx).Enabled {
		return after, nil
	}
	snap, err := s.accountAuditSourceSnapshot(ctx)
	if err != nil {
		return after, err
	}
	work, err := s.store.ListAccountAuditWork(ctx, after, 64)
	if err != nil {
		return after, err
	}
	if len(work) == 0 {
		return 0, nil
	}
	var failures error
	commits := make([]store.AccountAuditSnapshotCommit, 0, len(work))
	for _, item := range work {
		after = item.UserID
		snapshot, ok, evalErr := s.buildAccountAuditSnapshotAt(ctx, evalNow, subNow, item.UserID, snap)
		if evalErr != nil {
			failures = errors.Join(failures, fmt.Errorf("account %d: %w", item.UserID, evalErr))
		} else if ok {
			commits = append(commits, store.AccountAuditSnapshotCommit{Snapshot: snapshot, Revision: item.Revision})
		}
		if ctx.Err() != nil {
			failures = errors.Join(failures, ctx.Err())
			break
		}
	}
	if len(commits) > 0 && s.auditSettingsState(ctx).Enabled {
		saved, saveErr := s.store.SaveAccountAuditSnapshotsBatch(ctx, commits)
		if saveErr != nil {
			failures = errors.Join(failures, saveErr)
		}
		if len(saved) > 0 {
			s.publishRealtime("audit")
			userIDs := make([]int64, len(saved))
			for i, c := range saved {
				userIDs[i] = c.Snapshot.AccountID
			}
			eligible, eligErr := s.store.FilterAccountBaselineEligible(ctx, userIDs)
			if eligErr != nil {
				failures = errors.Join(failures, eligErr)
			} else if len(eligible) > 0 {
				baselineBatch := make([]auditrisk.Snapshot, 0, len(eligible))
				for _, c := range saved {
					if eligible[c.Snapshot.AccountID] {
						baselineBatch = append(baselineBatch, c.Snapshot)
					}
				}
				if baseErr := s.store.RecordAccountActivityBaselineBatch(ctx, baselineBatch, evalNow); baseErr != nil {
					failures = errors.Join(failures, baseErr)
				}
			}
		}
	}
	if ctx.Err() != nil {
		return after, failures
	}
	if len(work) < 64 {
		after = 0
	}
	return after, failures
}

func (s *Server) buildAccountAuditSnapshot(ctx context.Context, now time.Time, userID int64, sourceSnap *accountAuditSourceSnapshot) (auditrisk.Snapshot, bool, error) {
	return s.buildAccountAuditSnapshotAt(ctx, now, now, userID, sourceSnap)
}

func (s *Server) buildAccountAuditSnapshotAt(ctx context.Context, evalNow, subNow time.Time, userID int64, sourceSnap *accountAuditSourceSnapshot) (auditrisk.Snapshot, bool, error) {
	if !s.auditSettingsState(ctx).Enabled {
		return auditrisk.Snapshot{}, false, nil
	}
	configured := sourceSnap.auditPolicy
	sourceVersion := sourceSnap.policy.ID()
	policy := configured.Policy
	baseline, err := s.store.LoadAccountActivityBaseline(ctx, userID, evalNow, policy.Version, sourceVersion)
	if err != nil {
		return auditrisk.Snapshot{}, false, err
	}
	policy, _, err = auditrisk.AdaptPolicy(policy, baseline)
	if err != nil {
		return auditrisk.Snapshot{}, false, err
	}
	features, quality, sourcesByMinute, lastMin, err := s.store.LoadAccountAuditFeaturesWithSources(ctx, userID, evalNow, policy, sourceVersion, &baseline)
	if err != nil {
		return auditrisk.Snapshot{}, false, err
	}
	if err := s.attachAccountSubscriptionFeatures(ctx, &features, &quality, policy, sourceVersion, subNow, sourcesByMinute); err != nil {
		return auditrisk.Snapshot{}, false, err
	}
	features.Resources, err = s.store.LoadAccountAuditResourceDimensionsWithSummary(ctx, userID, evalNow, configured, quality, &lastMin)
	if err != nil {
		return auditrisk.Snapshot{}, false, err
	}
	snapshot, err := auditrisk.Evaluate(features, quality, policy, auditrisk.Versions{Model: "account-risk-v1", Baseline: fmt.Sprintf("histogram-v1:%d:%d", policy.ActivitySources.Start, policy.ActivitySources.Full), Source: sourceVersion}, evalNow)
	if err != nil {
		return auditrisk.Snapshot{}, false, err
	}
	return snapshot, true, nil
}

func (s *Server) StartAuditRiskWorker(ctx context.Context) {
	// The durable queue is the sole scheduling source; diagnostics do not score.
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	var minute int64
	var after int64
	var expiryOffset int
	var subscriptionMinute int64
	var subscriptionEnabled bool
	var subscriptionSynced bool
	var maintenanceMinute int64
	var retentionAt time.Time
	var disabledCleaned bool
	for {
		doneTick := s.trackWorkerTick("audit_risk_worker")
		now := time.Now().UTC()
		state := s.auditSettingsState(ctx)
		enabled := state.Enabled && state.Subscription
		if current := now.Truncate(time.Minute).Unix(); !subscriptionSynced || subscriptionEnabled != enabled || (enabled && subscriptionMinute != current) {
			if err := s.store.SetAccountSubscriptionCoverage(ctx, enabled, now); err != nil {
				logConfigurationError("subscription activity coverage", err)
			} else {
				subscriptionMinute = current
				subscriptionEnabled = enabled
				subscriptionSynced = true
			}
		}
		if state.Enabled {
			disabledCleaned = false
			current := now.Truncate(time.Minute).Unix()
			if minute != current {
				if err := s.recordAccountActivityExpectations(ctx, now); err != nil {
					logConfigurationError("account activity expected coverage", err)
				} else {
					minute = current
				}
			}
			if _, err := s.store.ApplyPendingAccountActivity(ctx, 64, now); err != nil {
				logConfigurationError("account activity apply", err)
			}
			if err := s.queueAccountActivityDirty(ctx); err != nil {
				logConfigurationError("account activity dirty", err)
			}
			var err error
			evalNow := auditEvaluationTime(now)
			expiryOffset, err = s.queueAccountActivityExpiry(ctx, evalNow, expiryOffset)
			if err != nil {
				logConfigurationError("account audit window advance", err)
			}
			after, err = s.evaluateAccountAuditWorkAt(ctx, evalNow, now, after)
			if err != nil {
				logConfigurationError("account audit evaluate", err)
			}
			if err := s.deliverAccountAuditNotifications(ctx, now); err != nil {
				logConfigurationError("account audit notifications", err)
			}
		} else {
			minute = 0
			after = 0
		}
		if current := now.Truncate(time.Minute).Unix(); maintenanceMinute != current {
			if state.Enabled || !disabledCleaned {
				cleanErr := s.store.CleanupAccountActivityPipeline(ctx, now)
				if cleanErr != nil {
					logConfigurationError("account activity retention", cleanErr)
				}
				var outboxErr, historyErr error
				if !state.Enabled || retentionAt.IsZero() || now.Sub(retentionAt) >= 15*time.Minute {
					if _, outboxErr = s.store.CleanupAccountAuditNotifications(ctx, now.Add(-7*24*time.Hour), 100); outboxErr != nil {
						logConfigurationError("account audit outbox retention", outboxErr)
					}
					if historyErr = s.store.CleanupAccountAuditHistory(ctx, now.Add(-30*24*time.Hour), 100); historyErr != nil {
						logConfigurationError("account audit history retention", historyErr)
					}
					if outboxErr == nil && historyErr == nil {
						retentionAt = now
					}
				}
				if !state.Enabled && cleanErr == nil && outboxErr == nil && historyErr == nil {
					disabledCleaned = true
				}
			}
			maintenanceMinute = current
		}
		doneTick()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
