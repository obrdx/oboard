package controller

import (
	"context"
	"time"

	"github.com/OboardProject/oboard/internal/auditactivity"
	"github.com/OboardProject/oboard/internal/auditrisk"
)

func clampExposureActivity(f *auditrisk.Features) {
	for i := range f.ExposureActivity {
		act := f.Activity[i].Sources
		exp := f.ExposureActivity[i].Sources
		if exp.Upper > act.Upper {
			exp.Upper = act.Upper
		}
		if exp.Lower > act.Lower {
			exp.Lower = act.Lower
		}
		if exp.Lower > exp.Upper {
			exp.Lower = exp.Upper
		}
		f.ExposureActivity[i] = auditrisk.Minute{Start: f.Activity[i].Start, Sources: exp}
	}
}

func minuteActivityComplete(minute auditrisk.Minute, q *auditrisk.Quality, policy auditrisk.Policy) bool {
	if minute.Sources.Lower != minute.Sources.Upper {
		return false
	}
	if minute.Sources.Upper < policy.ActivitySources.Full {
		return true
	}
	return q.CoverageComplete.State == auditrisk.Satisfied && q.SourceSetComplete.State == auditrisk.Satisfied
}

func (s *Server) attachAccountSubscriptionFeatures(ctx context.Context, f *auditrisk.Features, q *auditrisk.Quality, policy auditrisk.Policy, sourceVersion string, now time.Time, preloadedSources map[int64][]auditrisk.SourceActivity) error {
	defer clampExposureActivity(f)
	if !s.subscriptionAuditEnabled(ctx) {
		q.HistoryComplete = auditrisk.Dimension{State: auditrisk.Unknown, ReasonCode: "subscription_collection_disabled"}
		return nil
	}
	subscription, err := s.store.LoadAccountSubscriptionFeaturesForVersion(ctx, f.AccountID, now, sourceVersion)
	if err != nil {
		return err
	}
	if subscription.State.SourceVersion != sourceVersion {
		q.HistoryComplete = auditrisk.Dimension{State: auditrisk.Unknown, ReasonCode: "subscription_source_epoch_unavailable"}
		return nil
	}
	f.NovelRepeatedSources = auditrisk.CountRange{Lower: subscription.CandidateLower, Upper: subscription.CandidateUpper}
	q.HistoryComplete = auditrisk.Dimension{State: auditrisk.Unknown, ReasonCode: "subscription_history_incomplete"}
	if subscription.HistoryComplete {
		q.HistoryComplete = auditrisk.Dimension{State: auditrisk.Satisfied, ReasonCode: "subscription_history_complete"}
	}
	subPolicy := auditactivity.DefaultSubscriptionPolicy()
	baseUncertain := !subscription.HistoryComplete || subscription.CandidateLower != subscription.CandidateUpper
	timeAligned := q.TimeAligned.State == auditrisk.Satisfied
	if len(subscription.State.Seen) == 0 {
		for i, minute := range f.Activity {
			complete := timeAligned && !baseUncertain && minuteActivityComplete(minute, q, policy)
			upper := 0
			if !complete {
				upper = min(policy.ActivitySources.Full, minute.Sources.Upper)
			}
			f.ExposureActivity[i] = auditrisk.Minute{Start: minute.Start, Sources: auditrisk.CountRange{Upper: upper}}
		}
		return nil
	}
	freshNovel := 0
	for _, seen := range subscription.State.Seen {
		if now.Sub(seen.FirstSeen) < subPolicy.CandidateLifetime && seen.NoveltyAtFirstSeen == auditactivity.Novel {
			freshNovel++
		}
	}
	burstActive := !subscription.State.CapacityLimited && freshNovel >= auditactivity.NovelBurstThreshold
	for i, minute := range f.Activity {
		var sources []auditrisk.SourceActivity
		if preloadedSources != nil {
			sources = preloadedSources[minute.Start.Unix()]
		} else {
			sources, err = s.store.LoadAccountActivitySources(ctx, f.AccountID, minute.Start, sourceVersion)
			if err != nil {
				return err
			}
		}
		confirmed := make([]auditrisk.SourceActivity, 0, len(sources))
		uncertain := baseUncertain
		for _, source := range sources {
			seen, exists := subscription.State.Seen[source.SourceGroup]
			if !exists || seen.NoveltyAtFirstSeen != auditactivity.Novel {
				continue
			}
			if !auditactivity.QualifiesNovelExposure(seen, now, subPolicy) && !(burstActive && now.Sub(seen.FirstSeen) < subPolicy.CandidateLifetime) {
				continue
			}
			if minute.Start.Before(seen.FirstSeen) {
				// Byte counters are minute-wide. The first partial minute cannot prove
				// that its qualification bytes occurred after the configuration update.
				if minute.Start.Add(time.Minute).After(seen.FirstSeen) {
					uncertain = true
				}
				continue
			}
			confirmed = append(confirmed, source)
		}
		complete := timeAligned && !uncertain && minuteActivityComplete(minute, q, policy)
		aggregate, err := auditrisk.AggregateMinute(confirmed, complete, policy)
		if err != nil {
			return err
		}
		f.ExposureActivity[i] = auditrisk.Minute{Start: minute.Start, Sources: aggregate.Sources}
	}
	return nil
}
