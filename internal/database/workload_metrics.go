package database

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
)

type WorkloadVulnerabilityCounts struct {
	Workload     WorkloadRef
	Severity     VulnerabilitySeverityCounts
	KEV          int64
	KEVAvailable bool
}

func (db *DB) ListWorkloadVulnerabilityCounts(ctx context.Context) ([]WorkloadVulnerabilityCounts, error) {
	rows, err := db.pool.Query(ctx, `
		WITH counts AS (
			SELECT w.environment, w.team, w.name,
				count(*) FILTER (WHERE f.severity = 'CRITICAL') AS critical,
				count(*) FILTER (WHERE f.severity = 'HIGH') AS high,
				count(*) FILTER (WHERE f.severity = 'MEDIUM') AS medium,
				count(*) FILTER (WHERE f.severity = 'LOW') AS low,
				count(*) FILTER (WHERE f.severity = 'UNKNOWN') AS unknown,
				count(k.cve) AS kev
			FROM `+findingsFrom+`
			LEFT JOIN kev k ON k.cve = f.vulnerability_id
			WHERE s.team IS NULL
			GROUP BY w.environment, w.team, w.name
		)
		SELECT w.environment, w.team, w.name,
			coalesce(c.critical, 0), coalesce(c.high, 0), coalesce(c.medium, 0),
			coalesce(c.low, 0), coalesce(c.unknown, 0), coalesce(c.kev, 0),
			EXISTS (SELECT 1 FROM kev)
		FROM workloads w
		LEFT JOIN counts c USING (environment, team, name)
		JOIN images i ON i.id = w.image_id
		WHERE i.sbom_state = 'fetched' AND i.scanned_at IS NOT NULL`)
	if err != nil {
		return nil, fmt.Errorf("listing workload vulnerability counts: %w", err)
	}
	counts, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (WorkloadVulnerabilityCounts, error) {
		var c WorkloadVulnerabilityCounts
		err := row.Scan(&c.Workload.Environment, &c.Workload.Team, &c.Workload.Name,
			&c.Severity.Critical, &c.Severity.High, &c.Severity.Medium, &c.Severity.Low, &c.Severity.Unknown,
			&c.KEV, &c.KEVAvailable)
		return c, err
	})
	if err != nil {
		return nil, fmt.Errorf("listing workload vulnerability counts: %w", err)
	}
	return counts, nil
}
