package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/OboardProject/oboard/internal/auditrisk"
)

// baselinePolicyKey stays stable across threshold tuning so minor policy tweaks
// do not discard 14 days of learned per-account histograms.
const baselinePolicyKey = "histogram-v1"

// ExcludeAccountActivityBaseline is additive: shorter exclusions cannot undo a
// prior investigation/action hold. A controller must set this before evaluation.
func (s *Store) ExcludeAccountActivityBaseline(ctx context.Context, accountID int64, until time.Time) error {
	if accountID <= 0 {
		return ErrAccountActivityInvalid
	}
	_, err := s.db.ExecContext(ctx, `INSERT INTO account_activity_v1_baseline_exclusion VALUES(?,?) ON CONFLICT(account) DO UPDATE SET until_minute=MAX(until_minute,excluded.until_minute)`, accountID, until.UTC().Truncate(time.Minute).Unix())
	return err
}

type baselineCandidate struct {
	minute int64
	day    int64
	count  int
}

type preparedBaselineUpdate struct {
	snapshot   auditrisk.Snapshot
	candidates []baselineCandidate
	daysNeeded map[int64]struct{}
}

func prepareBaselineUpdate(snapshot auditrisk.Snapshot, cutoff, oldest int64) (*preparedBaselineUpdate, error) {
	if snapshot.AccountID <= 0 || snapshot.Versions.Source == "" || snapshot.Policy.Version == "" {
		return nil, ErrAccountActivityInvalid
	}
	if err := snapshot.Policy.Validate(); err != nil {
		return nil, err
	}
	if snapshot.Activity == nil || snapshot.Activity.Upper >= 40 || (snapshot.Exposure != nil && snapshot.Exposure.Lower >= 40) || snapshot.Quality.TimeAligned.State != auditrisk.Satisfied || snapshot.Quality.SourceSetComplete.State != auditrisk.Satisfied {
		return nil, nil
	}
	candidates := make([]baselineCandidate, 0, len(snapshot.Features.Activity))
	daysNeeded := make(map[int64]struct{}, 2)
	for _, minute := range snapshot.Features.Activity {
		m := minute.Start.Unix()
		// Note: we deliberately allow legitimate quiet minutes above the static
		// ActivitySources.Start threshold (up to SourceCapacity=32) to enter the
		// histogram; quiet-window gating (Activity.Upper < 40, no open event,
		// complete quality) already prevents anomalous periods from polluting it.
		if m > cutoff || m < oldest || minute.Sources.Lower != minute.Sources.Upper || minute.Sources.Lower <= 0 || minute.Sources.Lower > 32 {
			continue
		}
		day := m / 86400 * 86400
		candidates = append(candidates, baselineCandidate{minute: m, day: day, count: minute.Sources.Lower})
		daysNeeded[day] = struct{}{}
	}
	if len(candidates) == 0 {
		return nil, nil
	}
	return &preparedBaselineUpdate{snapshot: snapshot, candidates: candidates, daysNeeded: daysNeeded}, nil
}

func applyBaselineUpdateTx(ctx context.Context, tx *sql.Tx, item *preparedBaselineUpdate, minDay int64) error {
	var excluded int64
	err := tx.QueryRowContext(ctx, `SELECT until_minute FROM account_activity_v1_baseline_exclusion WHERE account=?`, item.snapshot.AccountID).Scan(&excluded)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	type dayState struct {
		hist    auditrisk.BaselineDay
		last    int64
		changed bool
	}
	states := make(map[int64]*dayState, len(item.daysNeeded))
	for day := range item.daysNeeded {
		st := &dayState{}
		var saved []byte
		err = tx.QueryRowContext(ctx, `SELECT histogram,last_minute FROM account_activity_v1_baseline WHERE account=? AND day=? AND policy=? AND version=?`, item.snapshot.AccountID, day, baselinePolicyKey, item.snapshot.Versions.Source).Scan(&saved, &st.last)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if len(saved) > 0 {
			if err = json.Unmarshal(saved, &st.hist); err != nil {
				return err
			}
		}
		states[day] = st
	}
	for _, c := range item.candidates {
		if c.minute <= excluded {
			continue
		}
		st := states[c.day]
		if c.minute <= st.last {
			continue
		}
		st.hist.Histogram[c.count]++
		st.last = c.minute
		st.changed = true
	}
	for day, st := range states {
		if !st.changed {
			continue
		}
		saved, err := json.Marshal(st.hist)
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO account_activity_v1_baseline VALUES(?,?,?,?,?,?) ON CONFLICT(account,day,policy,version) DO UPDATE SET histogram=excluded.histogram,last_minute=excluded.last_minute`, item.snapshot.AccountID, day, baselinePolicyKey, item.snapshot.Versions.Source, saved, st.last); err != nil {
			return err
		}
	}
	// Per-account indexed delete (PK leading column is account) avoids scanning the whole table.
	_, err = tx.ExecContext(ctx, `DELETE FROM account_activity_v1_baseline WHERE account=? AND (day<? OR policy<>? OR version<>?)`, item.snapshot.AccountID, minDay, baselinePolicyKey, item.snapshot.Versions.Source)
	return err
}

// RecordAccountActivityBaseline admits only complete, finalized, quiet evidence.
// A day is a fixed histogram, never a scan of raw connection history. Advancing
// the checkpoint and its histogram is one transaction; rereads add no samples.
func (s *Store) RecordAccountActivityBaseline(ctx context.Context, snapshot auditrisk.Snapshot, now time.Time) error {
	return s.RecordAccountActivityBaselineBatch(ctx, []auditrisk.Snapshot{snapshot}, now)
}

// RecordAccountActivityBaselineBatch performs read-only preflight across all
// snapshots and commits every eligible baseline histogram update in a single
// SQLite write transaction (zero write TXs when idle).
func (s *Store) RecordAccountActivityBaselineBatch(ctx context.Context, snapshots []auditrisk.Snapshot, now time.Time) error {
	if len(snapshots) == 0 {
		return nil
	}
	cutoff := now.UTC().Truncate(time.Minute).Unix() - 180
	oldest := now.Unix() - 14*86400
	minDay := now.UTC().Truncate(24*time.Hour).Unix() - 13*86400
	pending := make([]*preparedBaselineUpdate, 0, len(snapshots))
	var failures error
	for _, snapshot := range snapshots {
		prep, err := prepareBaselineUpdate(snapshot, cutoff, oldest)
		if err != nil {
			failures = errors.Join(failures, err)
			continue
		}
		if prep != nil {
			pending = append(pending, prep)
		}
	}
	if len(pending) == 0 {
		return failures
	}

	// Read-only preflight avoids opening a fsynced write transaction when every
	// finalized minute is already recorded or excluded.
	toWrite := make([]*preparedBaselineUpdate, 0, len(pending))
	for _, item := range pending {
		var excluded int64
		err := s.db.QueryRowContext(ctx, `SELECT until_minute FROM account_activity_v1_baseline_exclusion WHERE account=?`, item.snapshot.AccountID).Scan(&excluded)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			failures = errors.Join(failures, err)
			continue
		}
		existingLast := make(map[int64]int64, len(item.daysNeeded))
		dayErr := false
		for day := range item.daysNeeded {
			var last int64
			err = s.db.QueryRowContext(ctx, `SELECT last_minute FROM account_activity_v1_baseline WHERE account=? AND day=? AND policy=? AND version=?`, item.snapshot.AccountID, day, baselinePolicyKey, item.snapshot.Versions.Source).Scan(&last)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				failures = errors.Join(failures, err)
				dayErr = true
				break
			}
			existingLast[day] = last
		}
		if dayErr {
			continue
		}
		for _, c := range item.candidates {
			if c.minute > excluded && c.minute > existingLast[c.day] {
				toWrite = append(toWrite, item)
				break
			}
		}
	}
	if len(toWrite) == 0 {
		return failures
	}

	tx, err := s.db.BeginCountedTx(ctx, nil)
	if err != nil {
		return errors.Join(failures, err)
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `UPDATE account_activity_v1_clock SET now_seconds=MAX(now_seconds,?) WHERE id=1`, now.Unix()); err != nil {
		return errors.Join(failures, err)
	}
	written := 0
	for _, item := range toWrite {
		if _, err = tx.ExecContext(ctx, `SAVEPOINT sp_base`); err != nil {
			return errors.Join(failures, err)
		}
		if err = applyBaselineUpdateTx(ctx, tx.Tx, item, minDay); err != nil {
			_, _ = tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT sp_base`)
			_, _ = tx.ExecContext(ctx, `RELEASE SAVEPOINT sp_base`)
			failures = errors.Join(failures, err)
			continue
		}
		if _, err = tx.ExecContext(ctx, `RELEASE SAVEPOINT sp_base`); err != nil {
			return errors.Join(failures, err)
		}
		written++
	}
	if written == 0 {
		return failures
	}
	if err = tx.Commit(); err != nil {
		return errors.Join(failures, err)
	}
	return failures
}

func (s *Store) LoadAccountActivityBaseline(ctx context.Context, accountID int64, asOf time.Time, _ string, sourceVersion string) (auditrisk.Baseline, error) {
	var empty auditrisk.Baseline
	rows, err := s.db.QueryContext(ctx, `SELECT histogram FROM account_activity_v1_baseline WHERE account=? AND day>=? AND day<=? AND policy=? AND version=? ORDER BY day LIMIT 14`, accountID, asOf.UTC().Truncate(24*time.Hour).Unix()-13*86400, asOf.Unix(), baselinePolicyKey, sourceVersion)
	if err != nil {
		return empty, err
	}
	defer rows.Close()
	var days []auditrisk.BaselineDay
	for rows.Next() {
		var data []byte
		var day auditrisk.BaselineDay
		if err = rows.Scan(&data); err != nil {
			return empty, err
		}
		if err = json.Unmarshal(data, &day); err != nil {
			return empty, err
		}
		days = append(days, day)
	}
	if err = rows.Err(); err != nil {
		return empty, err
	}
	return auditrisk.SummarizeBaseline(days)
}
