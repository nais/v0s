package database

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

type WorkloadVulnerabilityCounts struct {
	Workload WorkloadRef
	Severity VulnerabilitySeverityCounts
	KEV      int64
}

// ListWorkloadVulnerabilityCounts counts unsuppressed vulnerabilities for every scanned workload,
// as ListWorkloadOverview does. kevLoaded is false until the KEV catalog has been loaded.
func (db *DB) ListWorkloadVulnerabilityCounts(ctx context.Context) (counts []WorkloadVulnerabilityCounts, kevLoaded bool, err error) {
	tx, err := db.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, false, fmt.Errorf("beginning transaction: %w", err)
	}
	defer func() { _ = tx.Rollback(context.WithoutCancel(ctx)) }()
	switch err := requireKEVCatalog(ctx, tx); {
	case err == nil:
		kevLoaded = true
	case !errors.Is(err, ErrUnavailable):
		return nil, false, err
	}
	var args sqlArgs
	where, err := FindingFilter{}.conditions(&args)
	if err != nil {
		return nil, false, err
	}
	rows, err := tx.Query(ctx, `WITH `+workloadCounts(and(where))+`
		SELECT w.environment, w.team, w.name,
			coalesce(c.critical, 0), coalesce(c.high, 0), coalesce(c.medium, 0),
			coalesce(c.low, 0), coalesce(c.unknown, 0), coalesce(c.kev_count, 0)
		FROM workloads w
		LEFT JOIN counts c USING (environment, team, name)
		JOIN images i ON i.id = w.image_id
		WHERE i.sbom_state = 'fetched' AND i.scanned_at IS NOT NULL`, args...)
	if err != nil {
		return nil, false, fmt.Errorf("listing workload vulnerability counts: %w", err)
	}
	counts, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (WorkloadVulnerabilityCounts, error) {
		var c WorkloadVulnerabilityCounts
		err := row.Scan(&c.Workload.Environment, &c.Workload.Team, &c.Workload.Name,
			&c.Severity.Critical, &c.Severity.High, &c.Severity.Medium, &c.Severity.Low, &c.Severity.Unknown, &c.KEV)
		return c, err
	})
	if err != nil {
		return nil, false, fmt.Errorf("listing workload vulnerability counts: %w", err)
	}
	return counts, kevLoaded, nil
}
