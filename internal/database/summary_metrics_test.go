package database_test

import (
	"context"
	"errors"
	"maps"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/nais/v0s/internal/database"
	"github.com/prometheus/client_golang/prometheus"
)

func assertSummaryPhases(t *testing.T, reg *prometheus.Registry, operation, selector string, want map[string]uint64) {
	t.Helper()
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]uint64{}
	for _, family := range families {
		if family.GetName() != "v0s_summary_phase_duration_seconds" {
			continue
		}
		for _, metric := range family.Metric {
			labels := map[string]string{}
			for _, label := range metric.Label {
				labels[label.GetName()] = label.GetValue()
			}
			if len(labels) != 4 || labels["operation"] != operation || labels["selector"] != selector {
				t.Fatalf("unexpected summary metric labels: %v", labels)
			}
			got[labels["phase"]+"/"+labels["result"]] += metric.GetHistogram().GetSampleCount()
		}
	}
	if !maps.Equal(got, want) {
		t.Fatalf("summary phases = %v; want %v", got, want)
	}
}

func TestSummaryPhaseMetrics(t *testing.T) {
	for _, tt := range []struct {
		name     string
		selector *database.WorkloadSelector
		batch    bool
	}{
		{name: "omitted"},
		{name: "empty", selector: &database.WorkloadSelector{}},
		{name: "explicit", selector: selectedWorkloads()},
		{name: "batch", selector: selectedWorkloads(), batch: true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			db := newWorkloadOverviewFixture(t)
			reg := prometheus.NewRegistry()
			db.RegisterSummaryMetrics(reg)
			operation, selector := "get", tt.name
			if tt.batch {
				operation, selector = "batch", "explicit"
				if _, err := db.BatchGetTeamSummaries(t.Context(), []string{"a", "b"}, "", tt.selector, database.FindingFilter{}); err != nil {
					t.Fatal(err)
				}
			} else if _, err := db.GetSummary(t.Context(), database.WorkloadFilter{Selector: tt.selector}, database.FindingFilter{}); err != nil {
				t.Fatal(err)
			}
			assertSummaryPhases(t, reg, operation, selector, map[string]uint64{
				"prepare/ok": 1, "pool_acquire/ok": 1, "begin/ok": 1,
				"kev_check/ok": 1, "aggregate/ok": 1, "rollback/ok": 1,
			})
			if got := db.Pool().Stat().AcquiredConns(); got != 0 {
				t.Fatalf("summary leaked %d connections", got)
			}
		})
	}
}

func TestSummaryPhaseMetricsFailures(t *testing.T) {
	for _, failure := range []string{"prepare", "kev_check", "aggregate"} {
		t.Run(failure, func(t *testing.T) {
			db := newWorkloadOverviewFixture(t)
			reg := prometheus.NewRegistry()
			db.RegisterSummaryMetrics(reg)
			selection := database.WorkloadFilter{}
			want := map[string]uint64{"prepare/ok": 1, "pool_acquire/ok": 1, "begin/ok": 1, "rollback/ok": 1}
			switch failure {
			case "prepare":
				selection.Selector = &database.WorkloadSelector{Workloads: []database.WorkloadRef{{Name: "incomplete"}}}
				want = map[string]uint64{"prepare/error": 1}
			case "kev_check":
				exec(t, db, "DELETE FROM kev")
				want["kev_check/error"] = 1
			case "aggregate":
				exec(t, db, "DROP TABLE findings")
				want["kev_check/ok"], want["aggregate/error"] = 1, 1
			}
			if _, err := db.GetSummary(t.Context(), selection, database.FindingFilter{}); err == nil {
				t.Fatal("summary unexpectedly succeeded")
			} else if failure == "kev_check" && !errors.Is(err, database.ErrUnavailable) {
				t.Fatalf("missing KEV: %v", err)
			}
			selector := "omitted"
			if selection.Selector != nil {
				selector = "explicit"
			}
			assertSummaryPhases(t, reg, "get", selector, want)
			if got := db.Pool().Stat().AcquiredConns(); got != 0 {
				t.Fatalf("failed summary leaked %d connections", got)
			}
		})
	}
}

func TestSummaryPhaseMetricsBlockedAcquire(t *testing.T) {
	fixture := newWorkloadOverviewFixture(t)
	cfg := fixture.Pool().Config()
	cfg.MaxConns = 1
	pool, err := pgxpool.NewWithConfig(t.Context(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	db := database.WithPool(pool)
	reg := prometheus.NewRegistry()
	db.RegisterSummaryMetrics(reg)
	conn, err := pool.Acquire(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := db.GetSummary(ctx, database.WorkloadFilter{}, database.FindingFilter{}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("blocked summary: %v", err)
	}
	assertSummaryPhases(t, reg, "get", "omitted", map[string]uint64{"prepare/ok": 1, "pool_acquire/error": 1})
	conn.Release()
	if err := db.Ping(t.Context()); err != nil {
		t.Fatalf("pool unusable after canceled acquire: %v", err)
	}
	if got := pool.Stat().AcquiredConns(); got != 0 {
		t.Fatalf("canceled acquire leaked %d connections", got)
	}
}
