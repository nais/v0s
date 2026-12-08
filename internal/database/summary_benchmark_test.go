package database_test

import (
	"fmt"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nais/v0s/internal/database"
)

func BenchmarkTenantSummarySelectors(b *testing.B) {
	benchmarkTenantSummarySelectors(b, false)
}

func BenchmarkTenantSummarySelectorPlans(b *testing.B) {
	benchmarkTenantSummarySelectors(b, true)
}

func benchmarkTenantSummarySelectors(b *testing.B, explain bool) {
	seed, filter, _ := newVulnerabilitiesBenchmarkWithIDs(b, 40, 13000)
	if _, err := seed.Pool().Exec(b.Context(), `
		INSERT INTO kev (cve, date_added, known_ransomware_campaign)
		VALUES ('CVE-00001', '2026-01-02', false),
			('CVE-00123', '2026-01-02', false),
			('CVE-13000', '2026-01-02', false);
		ANALYZE kev;
	`); err != nil {
		b.Fatal(err)
	}
	for _, mode := range []string{"auto", "force_custom_plan", "force_generic_plan"} {
		b.Run(mode, func(b *testing.B) {
			for _, scenario := range []struct {
				name      string
				selection *database.WorkloadSelector
				workloads []database.WorkloadRef
			}{
				{"omitted", nil, filter.Selector.Workloads},
				{"empty", &database.WorkloadSelector{}, nil},
				{"explicit_all", filter.Selector, filter.Selector.Workloads},
				{"explicit_subset", &database.WorkloadSelector{Workloads: filter.Selector.Workloads[:500]}, filter.Selector.Workloads[:500]},
			} {
				b.Run(scenario.name, func(b *testing.B) {
					trace := &vulnerabilityTrace{}
					cfg := seed.Pool().Config()
					cfg.MaxConns = 1
					cfg.ConnConfig.RuntimeParams["plan_cache_mode"] = mode
					cfg.ConnConfig.Tracer = trace
					pool, err := pgxpool.NewWithConfig(b.Context(), cfg)
					if err != nil {
						b.Fatal(err)
					}
					b.Cleanup(pool.Close)
					db := database.WithPool(pool)
					want := expectedTenantSummary(b, scenario.workloads)
					selection := database.WorkloadFilter{Selector: scenario.selection}
					for range 6 {
						if got, err := db.GetSummary(b.Context(), selection, database.FindingFilter{}); err != nil || got != want {
							b.Fatalf("warm-up summary = %+v, %v; want %+v", got, err, want)
						}
					}
					query := trace.queries[len(trace.queries)-1]
					const preparedStats = `SELECT name, generic_plans, custom_plans, pg_backend_pid()
				FROM pg_prepared_statements WHERE statement = $1`
					var statementName string
					var genericBefore, customBefore int64
					var pidBefore uint32
					if err := pool.QueryRow(b.Context(), preparedStats, query.sql).Scan(
						&statementName, &genericBefore, &customBefore, &pidBefore,
					); err != nil {
						b.Fatal(err)
					}
					trace.queries = nil
					acquireBefore := db.Pool().Stat().AcquireDuration()
					for b.Loop() {
						got, err := db.GetSummary(b.Context(), selection, database.FindingFilter{})
						if err != nil || got != want {
							b.Fatalf("summary = %+v, %v; want %+v", got, err, want)
						}
					}
					b.ReportMetric(float64((db.Pool().Stat().AcquireDuration()-acquireBefore).Nanoseconds())/float64(b.N), "acquire-ns/op")
					var nameAfter string
					var genericAfter, customAfter int64
					var pidAfter uint32
					if err := pool.QueryRow(b.Context(), preparedStats, query.sql).Scan(
						&nameAfter, &genericAfter, &customAfter, &pidAfter,
					); err != nil {
						b.Fatal(err)
					}
					generic, custom := genericAfter-genericBefore, customAfter-customBefore
					if nameAfter != statementName || pidAfter != pidBefore || generic+custom != int64(b.N) {
						b.Fatalf("prepared statement changed or execution counts differ: name %q/%q, pid %d/%d, generic %d + custom %d; want %d",
							statementName, nameAfter, pidBefore, pidAfter, generic, custom, b.N)
					}
					if len(query.args) > 0 && mode == "force_custom_plan" && generic != 0 || mode == "force_generic_plan" && custom != 0 {
						b.Fatalf("unexpected plan type for %s: generic %d, custom %d", mode, generic, custom)
					}
					b.ReportMetric(float64(generic)/float64(b.N), "generic-plans/op")
					b.ReportMetric(float64(custom)/float64(b.N), "custom-plans/op")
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
					explainSQL := "EXPLAIN (ANALYZE, BUFFERS, SETTINGS, TIMING OFF) EXECUTE " + pgx.Identifier{statementName}.Sanitize()
					if len(query.args) > 0 {
						parameters := make([]string, len(query.args))
						for i := range parameters {
							parameters[i] = fmt.Sprintf("$%d::text[]", i+1)
						}
						explainSQL += "(" + strings.Join(parameters, ", ") + ")"
					}
					explainArgs := append([]any{pgx.QueryExecModeSimpleProtocol}, query.args...)
					rows, err := pool.Query(b.Context(), explainSQL, explainArgs...)
					if err != nil {
						b.Fatal(err)
					}
					plan, err := pgx.CollectRows(rows, pgx.RowTo[string])
					if err != nil {
						b.Fatal(err)
					}
					b.Logf("actual prepared aggregate plan (%s):\n%s", mode, strings.Join(plan, "\n"))
				})
			}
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
