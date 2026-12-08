package database_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/nais/v0s/internal/database"
)

func BenchmarkTenantSummarySelectors(b *testing.B) {
	benchmarkTenantSummarySelectors(b, false)
}

func BenchmarkTenantSummarySelectorPlans(b *testing.B) {
	benchmarkTenantSummarySelectors(b, true)
}

func benchmarkTenantSummarySelectors(b *testing.B, explain bool) {
	db, filter, trace := newVulnerabilitiesBenchmarkWithIDs(b, 40, 13000)
	if _, err := db.Pool().Exec(b.Context(), `
		INSERT INTO kev (cve, date_added, known_ransomware_campaign)
		VALUES ('CVE-00001', '2026-01-02', false),
			('CVE-00123', '2026-01-02', false),
			('CVE-13000', '2026-01-02', false);
		ANALYZE kev;
	`); err != nil {
		b.Fatal(err)
	}
	for _, scenario := range []struct {
		name      string
		selection *database.WorkloadSelector
		workloads []database.WorkloadRef
	}{
		{"omitted", nil, filter.Selector.Workloads},
		{"explicit_all", filter.Selector, filter.Selector.Workloads},
		{"explicit_subset", &database.WorkloadSelector{Workloads: filter.Selector.Workloads[:500]}, filter.Selector.Workloads[:500]},
	} {
		b.Run(scenario.name, func(b *testing.B) {
			want := expectedTenantSummary(b, scenario.workloads)
			selection := database.WorkloadFilter{Selector: scenario.selection}
			trace.queries = nil
			acquireBefore := db.Pool().Stat().AcquireDuration()
			for b.Loop() {
				got, err := db.GetSummary(b.Context(), selection, database.FindingFilter{})
				if err != nil || got != want {
					b.Fatalf("summary = %+v, %v; want %+v", got, err, want)
				}
			}
			b.ReportMetric(float64((db.Pool().Stat().AcquireDuration()-acquireBefore).Nanoseconds())/float64(b.N), "acquire-ns/op")
			if len(trace.queries) != b.N {
				b.Fatalf("got %d aggregate queries for %d iterations", len(trace.queries), b.N)
			}
			var aggregateNanos int64
			for _, query := range trace.queries {
				aggregateNanos += query.duration.Nanoseconds()
			}
			b.ReportMetric(float64(aggregateNanos)/float64(b.N), "aggregate-ns/op")
			if !explain {
				return
			}
			query := trace.queries[0]
			rows, err := db.Pool().Query(b.Context(), "EXPLAIN (ANALYZE, BUFFERS, SETTINGS) "+query.sql, query.args...)
			if err != nil {
				b.Fatal(err)
			}
			plan, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				b.Fatal(err)
			}
			b.Logf("actual aggregate plan:\n%s", strings.Join(plan, "\n"))
		})
	}
}

func expectedTenantSummary(b *testing.B, workloads []database.WorkloadRef) database.Summary {
	b.Helper()
	var want database.Summary
	severities := map[int]int{}
	for _, workload := range workloads {
		var number int
		if _, err := fmt.Sscanf(workload.Name, "app-%d", &number); err != nil {
			b.Fatal(err)
		}
		image := (number-1)%3200 + 1
		kevWorkload := false
		for pkg := 1; pkg <= 40; pkg++ {
			if number <= 500 && pkg == 1 {
				continue
			}
			id := (image*37+pkg)%13000 + 1
			rank := (image*37 + pkg) % 5
			if pkg%7 == 0 {
				rank = 0
			}
			if current, ok := severities[id]; !ok || rank > current {
				severities[id] = rank
			}
			want.FindingCount++
			kevWorkload = kevWorkload || id == 1 || id == 123 || id == 13000
		}
		want.AffectedWorkloadCount++
		if kevWorkload {
			want.KEVAffectedWorkloadCount++
		}
	}
	want.UniqueVulnerabilityCount = int64(len(severities))
	for id, rank := range severities {
		if id == 1 || id == 123 || id == 13000 {
			want.UniqueKEVVulnerabilityCount++
		}
		switch rank {
		case 4:
			want.SeverityCounts.Critical++
		case 3:
			want.SeverityCounts.High++
		case 2:
			want.SeverityCounts.Medium++
		case 1:
			want.SeverityCounts.Low++
		case 0:
			want.SeverityCounts.Unknown++
		}
	}
	want.Coverage.TotalWorkloadCount = int64(len(workloads))
	want.Coverage.PendingCount = int64(len(workloads))
	return want
}
