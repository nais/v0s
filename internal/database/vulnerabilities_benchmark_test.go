package database_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nais/v0s/internal/database"
	"github.com/nais/v0s/internal/database/databasetest"
)

type vulnerabilityQuery struct {
	sql      string
	args     []any
	duration time.Duration
}

type vulnerabilityTrace struct {
	queries []vulnerabilityQuery
}

type vulnerabilityQueryStart struct {
	query vulnerabilityQuery
	at    time.Time
}

type vulnerabilityTraceKey struct{}

func (tr *vulnerabilityTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	return context.WithValue(ctx, vulnerabilityTraceKey{}, vulnerabilityQueryStart{
		query: vulnerabilityQuery{sql: data.SQL, args: slices.Clone(data.Args)},
		at:    time.Now(),
	})
}

func (tr *vulnerabilityTrace) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryEndData) {
	start := ctx.Value(vulnerabilityTraceKey{}).(vulnerabilityQueryStart)
	if strings.HasPrefix(start.query.sql, "WITH grouped AS") || strings.HasPrefix(start.query.sql, "WITH selected_images AS") ||
		strings.HasPrefix(start.query.sql, "WITH selected AS (") {
		start.query.duration = time.Since(start.at)
		tr.queries = append(tr.queries, start.query)
	}
}

func newVulnerabilitiesBenchmark(b *testing.B, perImage int) (*database.DB, database.FindingFilter, *vulnerabilityTrace) {
	return newVulnerabilitiesBenchmarkWithIDs(b, perImage, 2000)
}

func newVulnerabilitiesBenchmarkWithIDs(b *testing.B, perImage, vulnerabilityCount int) (*database.DB, database.FindingFilter, *vulnerabilityTrace) {
	b.Helper()
	seed, url := databasetest.NewWithURL(b)
	ctx := context.Background()
	if _, err := seed.Pool().Exec(ctx, `
		INSERT INTO images (name, digest)
		SELECT 'registry/app-' || n, 'sha256:' || n FROM generate_series(1, 3200) n;
		INSERT INTO workloads (environment, team, name, image_reference, image_id)
		SELECT 'prod', 'team-' || lpad(((n-1)/50)::text, 3, '0'),
			'app-' || lpad(n::text, 5, '0'), 'registry/app:' || n, (n-1)%3200+1
		FROM generate_series(1, 5000) n;
	`); err != nil {
		b.Fatal(err)
	}
	if _, err := seed.Pool().Exec(ctx, `
		INSERT INTO vulnerabilities (id, title, db_version)
		SELECT 'CVE-' || lpad(n::text, 5, '0'), 'Synthetic vulnerability ' || n, now()
		FROM generate_series(1, $1::int) n;
	`, vulnerabilityCount); err != nil {
		b.Fatal(err)
	}
	if _, err := seed.Pool().Exec(ctx, `
		INSERT INTO findings (image_id, vulnerability_id, purl, package_key,
			installed_version, fixed_version, status, severity)
		SELECT i.id, 'CVE-' || lpad(((i.id * 37 + n) % $2::int + 1)::text, 5, '0'),
			'pkg:npm/package-' || n || '@1', 'pkg:npm/package-' || n, '1',
			CASE WHEN n % 3 = 0 THEN '' ELSE '2' END, 'fixed',
			(ARRAY['UNKNOWN', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL'])[
				CASE WHEN n % 7 = 0 THEN 1 ELSE (i.id * 37 + n) % 5 + 1 END]
		FROM images i CROSS JOIN generate_series(1, $1::int) n
	`, perImage, vulnerabilityCount); err != nil {
		b.Fatal(err)
	}
	if _, err := seed.Pool().Exec(ctx, `
		INSERT INTO suppressions (team, environment, workload, image_name,
			package_key, vulnerability_id, state, detail, updated_by)
		SELECT w.team, w.environment, w.name, i.name, f.package_key,
			f.vulnerability_id, 'accepted_risk', 'synthetic', 'benchmark'
		FROM workloads w JOIN images i ON i.id = w.image_id
		JOIN findings f ON f.image_id = i.id
		WHERE w.name <= 'app-00500' AND f.package_key = 'pkg:npm/package-1';
	`); err != nil {
		b.Fatal(err)
	}
	if _, err := seed.Pool().Exec(ctx, "VACUUM (ANALYZE)"); err != nil {
		b.Fatal(err)
	}
	rows, err := seed.Pool().Query(ctx, "SELECT environment, team, name FROM workloads ORDER BY environment, team, name")
	if err != nil {
		b.Fatal(err)
	}
	workloads, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (database.WorkloadRef, error) {
		var workload database.WorkloadRef
		err := row.Scan(&workload.Environment, &workload.Team, &workload.Name)
		return workload, err
	})
	if err != nil {
		b.Fatal(err)
	}
	trace := &vulnerabilityTrace{}
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		b.Fatal(err)
	}
	cfg.ConnConfig.Tracer = trace
	cfg.ConnConfig.RuntimeParams["statement_timeout"] = "120s"
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(pool.Close)
	db := database.WithPool(pool)
	if err := db.Ping(ctx); err != nil {
		b.Fatal(err)
	}
	var version, workMem, sharedBuffers string
	if err := pool.QueryRow(ctx, `SELECT version(), current_setting('work_mem'),
		current_setting('shared_buffers')`).Scan(&version, &workMem, &sharedBuffers); err != nil {
		b.Fatal(err)
	}
	b.Logf("%s; work_mem=%s shared_buffers=%s; 5000 workloads, 3200 images, %d CVEs, %d findings, %d occurrences, 500 suppressions",
		version, workMem, sharedBuffers, vulnerabilityCount, 3200*perImage, 5000*perImage)
	return db, database.FindingFilter{
		Suppressed: database.SuppressedInclude,
		Selector:   &database.WorkloadSelector{Workloads: workloads},
	}, trace
}

func BenchmarkListVulnerabilities(b *testing.B) {
	benchmarkListVulnerabilities(b, false)
}

func BenchmarkListVulnerabilitiesPlans(b *testing.B) {
	benchmarkListVulnerabilities(b, true)
}

func benchmarkListVulnerabilities(b *testing.B, explain bool) {
	for _, perImage := range []int{40, 400} {
		b.Run(fmt.Sprintf("findings_per_image_%d", perImage), func(b *testing.B) {
			db, filter, trace := newVulnerabilitiesBenchmark(b, perImage)
			ctx := context.Background()
			first, err := db.ListVulnerabilities(ctx, filter, database.Page{Size: 20}, database.VulnerabilityOrder{})
			if err != nil {
				b.Fatal(err)
			}
			second, err := db.ListVulnerabilities(ctx, filter, database.Page{Size: 20, Token: first.NextPageToken}, database.VulnerabilityOrder{})
			if err != nil {
				b.Fatal(err)
			}
			for _, scenario := range []struct {
				name string
				page database.Page
				want database.VulnerabilityList
			}{
				{"first", database.Page{Size: 20}, first},
				{"next", database.Page{Size: 20, Token: first.NextPageToken}, second},
				{"previous", database.Page{Size: 20, Token: second.Cursors[0], Direction: database.PageBackward}, first},
			} {
				b.Run(scenario.name, func(b *testing.B) {
					trace.queries = nil
					acquireBefore := db.Pool().Stat().AcquireDuration()
					for b.Loop() {
						list, err := db.ListVulnerabilities(ctx, filter, scenario.page, database.VulnerabilityOrder{})
						if err != nil {
							b.Fatal(err)
						}
						if list.TotalCount != 2000 || !slices.Equal(list.Vulnerabilities, scenario.want.Vulnerabilities) ||
							!slices.Equal(list.Cursors, scenario.want.Cursors) || list.PageInfo != scenario.want.PageInfo {
							b.Fatalf("unexpected page: %+v", list)
						}
					}
					b.ReportMetric(float64((db.Pool().Stat().AcquireDuration()-acquireBefore).Nanoseconds())/float64(b.N), "acquire-ns/op")
					phases := map[string]time.Duration{"count": 0, "page": 0, "probe": 0}
					for _, query := range trace.queries {
						phase := vulnerabilityQueryPhase(query.sql)
						phases[phase] += query.duration
					}
					for phase, duration := range phases {
						b.ReportMetric(float64(duration.Nanoseconds())/float64(b.N), phase+"-ns/op")
						b.Logf("%s: %.3f ms/op (%d iterations)", phase, float64(duration.Microseconds())/1000/float64(b.N), b.N)
					}
					if !explain {
						return
					}
					conn, err := db.Pool().Acquire(ctx)
					if err != nil {
						b.Fatal(err)
					}
					defer conn.Release()
					explained := map[string]bool{}
					for _, query := range trace.queries {
						phase := vulnerabilityQueryPhase(query.sql)
						if explained[phase] {
							continue
						}
						explained[phase] = true
						rows, err := conn.Query(ctx, "EXPLAIN (ANALYZE, BUFFERS) "+query.sql, query.args...)
						if err != nil {
							b.Fatal(err)
						}
						plan, err := pgx.CollectRows(rows, pgx.RowTo[string])
						if err != nil {
							b.Fatal(err)
						}
						b.Logf("%s:\n%s", phase, strings.Join(plan, "\n"))
					}
				})
			}
		})
	}
}

func vulnerabilityQueryPhase(sql string) string {
	switch {
	case strings.Contains(sql, "SELECT count(*)"):
		return "count"
	case strings.Contains(sql, "SELECT EXISTS"):
		return "probe"
	default:
		return "page"
	}
}
