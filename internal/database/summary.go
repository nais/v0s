package database

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

type Summary struct {
	FindingCount                int64
	UniqueVulnerabilityCount    int64
	AffectedWorkloadCount       int64
	SeverityCounts              VulnerabilitySeverityCounts
	UniqueKEVVulnerabilityCount int64
	KEVAffectedWorkloadCount    int64
	Coverage                    WorkloadCoverage
}

type WorkloadCoverage struct {
	TotalWorkloadCount   int64
	ScannedCount         int64
	PendingCount         int64
	NoSBOMCount          int64
	FailedCount          int64
	UnresolvedImageCount int64
}

const MaxTeamSummaryBatchSize = 100

type TeamSummary struct {
	Team    string
	Summary Summary
}

func (db *DB) GetSummary(ctx context.Context, selection WorkloadFilter, filter FindingFilter) (Summary, error) {
	results, err := db.summaries(ctx, selection, filter, nil)
	if err != nil {
		return Summary{}, err
	}
	if len(results) != 1 {
		return Summary{}, fmt.Errorf("reading summary: expected one result, got %d", len(results))
	}
	return results[0].Summary, nil
}

func (db *DB) BatchGetTeamSummaries(ctx context.Context, teams []string, environment string, selector *WorkloadSelector, filter FindingFilter) ([]TeamSummary, error) {
	if len(teams) == 0 || len(teams) > MaxTeamSummaryBatchSize {
		return nil, fmt.Errorf("teams must contain 1 to %d entries: %w", MaxTeamSummaryBatchSize, ErrInvalid)
	}
	seen := make(map[string]bool, len(teams))
	for _, team := range teams {
		if strings.TrimSpace(team) == "" || seen[team] {
			return nil, fmt.Errorf("teams must be nonempty and distinct: %w", ErrInvalid)
		}
		seen[team] = true
	}
	return db.summaries(ctx, WorkloadFilter{Teams: teams, Environment: environment, Selector: selector}, filter, teams)
}

func (db *DB) summaries(ctx context.Context, selection WorkloadFilter, filter FindingFilter, teams []string) ([]TeamSummary, error) {
	observation := db.summaryObservation(selection, teams)
	start := time.Now()
	selection, err := selection.normalized()
	if err != nil {
		observation.record("prepare", start, err)
		return nil, err
	}
	filter, err = normalizeUnscopedFindingFilter(filter)
	if err != nil {
		observation.record("prepare", start, err)
		return nil, err
	}
	var args sqlArgs
	selected := and(selection.conditions(&args))
	compact := teams == nil && selection.Selector != nil && len(selection.Selector.Workloads) > 0
	var where []string
	if !compact {
		where = selection.conditions(&args)
	}
	findingWhere, err := filter.findingConditions(&args)
	if err != nil {
		observation.record("prepare", start, err)
		return nil, err
	}
	where = append(where, findingWhere...)
	group := "''::text"
	requested := "SELECT ''::text AS scope, 1::bigint AS position"
	if teams != nil {
		group = "w.team"
		requested = "SELECT scope, position FROM unnest(" + args.add(teams) + "::text[]) WITH ORDINALITY AS t(scope, position)"
	}
	selectedColumns := group + " AS scope, "
	matchingColumns := group + " AS scope, w.environment, w.team, w.name, "
	workloadColumns := "scope, environment, team, name"
	matchingFrom := findingsFrom
	suppressionCTE := ""
	if compact {
		selectedColumns += "row_number() OVER () AS workload_id, w.environment, w.team, w.name, w.image_id, "
		matchingColumns = "w.scope, w.workload_id, "
		workloadColumns = "scope, workload_id"
		suppressionCTE = `, selected_suppressions AS MATERIALIZED (
			SELECT w.workload_id, s.team, s.package_key, s.vulnerability_id
			FROM selected w
			JOIN images i ON i.id = w.image_id
			JOIN suppressions s ON s.team = w.team AND s.environment = w.environment
				AND s.workload = w.name AND s.image_name = i.name
		)`
		matchingFrom = `selected w
			JOIN images i ON i.id = w.image_id
			JOIN findings f ON f.image_id = w.image_id
			LEFT JOIN selected_suppressions s ON s.workload_id = w.workload_id
				AND s.package_key = f.package_key AND s.vulnerability_id = f.vulnerability_id`
	}
	rank := severityRank("f.severity")
	query := `WITH selected AS (
		SELECT ` + selectedColumns + `CASE
			WHEN i.id IS NULL THEN 'unresolved'
			WHEN i.sbom_state = 'missing' THEN 'no_sbom'
			WHEN i.sbom_state = 'failed' THEN 'failed'
			WHEN i.sbom_state <> 'fetched' THEN 'pending'
			WHEN i.scanned_at IS NOT NULL THEN 'scanned'
			WHEN i.error <> '' THEN 'failed'
			ELSE 'pending' END AS status
		FROM workloads w LEFT JOIN images i ON i.id = w.image_id
		WHERE ` + selected + `
	)` + suppressionCTE + `, matching AS (
		SELECT ` + matchingColumns + `f.vulnerability_id,
			` + rank + ` AS severity_rank, k.cve IS NOT NULL AS kev
		FROM ` + matchingFrom + ` LEFT JOIN kev k ON k.cve = f.vulnerability_id
		WHERE ` + and(where) + `
	), per_vulnerability AS (
		SELECT scope, vulnerability_id, count(*) AS findings, max(severity_rank) AS severity_rank,
			bool_or(kev) AS kev
		FROM matching GROUP BY scope, vulnerability_id
	), finding_totals AS (
		SELECT scope, sum(findings)::bigint AS finding_count, count(*) AS unique_count,
			count(*) FILTER (WHERE kev) AS kev_count,
			count(*) FILTER (WHERE severity_rank = 4) AS critical,
			count(*) FILTER (WHERE severity_rank = 3) AS high,
			count(*) FILTER (WHERE severity_rank = 2) AS medium,
			count(*) FILTER (WHERE severity_rank = 1) AS low,
			count(*) FILTER (WHERE severity_rank = 0) AS unknown
		FROM per_vulnerability GROUP BY scope
	), per_workload AS (
		SELECT ` + workloadColumns + `, bool_or(kev) AS kev
		FROM matching GROUP BY ` + workloadColumns + `
	), workload_totals AS (
		SELECT scope, count(*) AS affected_count,
			count(*) FILTER (WHERE kev) AS kev_affected_count
		FROM per_workload GROUP BY scope
	), coverage AS (
		SELECT scope, count(*) AS total,
			count(*) FILTER (WHERE status = 'scanned') AS scanned,
			count(*) FILTER (WHERE status = 'pending') AS pending,
			count(*) FILTER (WHERE status = 'no_sbom') AS no_sbom,
			count(*) FILTER (WHERE status = 'failed') AS failed,
			count(*) FILTER (WHERE status = 'unresolved') AS unresolved
		FROM selected GROUP BY scope
	), requested AS (
		` + requested + `
	)
	SELECT scope, coalesce(finding_count, 0), coalesce(unique_count, 0), coalesce(affected_count, 0),
		coalesce(critical, 0), coalesce(high, 0), coalesce(medium, 0), coalesce(low, 0), coalesce(unknown, 0),
		coalesce(kev_count, 0), coalesce(kev_affected_count, 0), coalesce(total, 0),
		coalesce(scanned, 0), coalesce(pending, 0), coalesce(no_sbom, 0), coalesce(failed, 0), coalesce(unresolved, 0)
	FROM requested
	LEFT JOIN finding_totals USING (scope)
	LEFT JOIN workload_totals USING (scope)
	LEFT JOIN coverage USING (scope)
	ORDER BY position`
	observation.record("prepare", start, nil)
	start = time.Now()
	conn, err := db.pool.Acquire(ctx)
	observation.record("pool_acquire", start, err)
	if err != nil {
		return nil, fmt.Errorf("acquiring summary connection: %w", err)
	}
	defer conn.Release()
	start = time.Now()
	tx, err := conn.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	observation.record("begin", start, err)
	if err != nil {
		return nil, fmt.Errorf("beginning transaction: %w", err)
	}
	defer func() {
		start := time.Now()
		err := tx.Rollback(context.WithoutCancel(ctx))
		if errors.Is(err, pgx.ErrTxClosed) {
			err = nil
		}
		observation.record("rollback", start, err)
		if err != nil {
			slog.ErrorContext(ctx, "rolling back summary transaction", "err", err)
		}
	}()
	start = time.Now()
	err = requireKEVCatalog(ctx, tx)
	observation.record("kev_check", start, err)
	if err != nil {
		return nil, err
	}
	start = time.Now()
	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		observation.record("aggregate", start, err)
		return nil, fmt.Errorf("reading summaries: %w", err)
	}
	results, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (TeamSummary, error) {
		var item TeamSummary
		result := &item.Summary
		s, c := &result.SeverityCounts, &result.Coverage
		err := row.Scan(&item.Team,
			&result.FindingCount, &result.UniqueVulnerabilityCount, &result.AffectedWorkloadCount,
			&s.Critical, &s.High, &s.Medium, &s.Low, &s.Unknown,
			&result.UniqueKEVVulnerabilityCount, &result.KEVAffectedWorkloadCount,
			&c.TotalWorkloadCount, &c.ScannedCount, &c.PendingCount, &c.NoSBOMCount, &c.FailedCount, &c.UnresolvedImageCount,
		)
		return item, err
	})
	observation.record("aggregate", start, err)
	if err != nil {
		return nil, fmt.Errorf("reading summaries: %w", err)
	}
	if teams != nil && len(results) != len(teams) {
		return nil, fmt.Errorf("reading summaries: expected %d results, got %d", len(teams), len(results))
	}
	return results, nil
}
