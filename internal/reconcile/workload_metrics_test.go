package reconcile

import (
	"context"
	"testing"
	"time"

	"github.com/nais/v0s/internal/database/databasetest"
	"github.com/nais/v0s/internal/v0s"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestWorkloadMetricsRefresh(t *testing.T) {
	ctx := t.Context()
	db := databasetest.New(t)
	if err := db.SyncWorkloadImages(ctx, "dev", []v0s.WorkloadImage{{
		Environment: "dev", Team: "team", Workload: "app", ImageName: "registry/app", Digest: "sha256:a",
	}}); err != nil {
		t.Fatal(err)
	}
	images, err := db.DueSBOMFetches(ctx, 1)
	if err != nil || len(images) != 1 {
		t.Fatalf("due image: %v, %v", images, err)
	}
	if err := db.StoreSBOM(ctx, images[0].ID, []byte("sbom")); err != nil {
		t.Fatal(err)
	}
	if err := db.StoreScan(ctx, images[0].ID, time.Now(), v0s.ScanResult{}); err != nil {
		t.Fatal(err)
	}

	m := NewMetrics(prometheus.NewRegistry(), db, fakeScanner{})
	if err := m.refreshWorkloads(ctx); err != nil {
		t.Fatal(err)
	}
	succeeded := testutil.ToFloat64(m.workloadsSuccess)
	if succeeded == 0 {
		t.Fatal("success timestamp not set")
	}

	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := m.refreshWorkloads(canceled); err == nil {
		t.Fatal("refresh with canceled context succeeded")
	}
	if n := testutil.CollectAndCount(m.workloads, "nais_workload_vulnerabilities"); n != 5 {
		t.Errorf("severity series after failed refresh = %d, want the previous 5", n)
	}
	if got := testutil.ToFloat64(m.workloadsSuccess); got != succeeded {
		t.Errorf("failed refresh moved the success timestamp to %v", got)
	}

	if err := db.SyncWorkloadImages(ctx, "dev", nil); err != nil {
		t.Fatal(err)
	}
	if err := m.refreshWorkloads(ctx); err != nil {
		t.Fatal(err)
	}
	if n := testutil.CollectAndCount(m.workloads, "nais_workload_vulnerabilities"); n != 0 {
		t.Errorf("severity series after the workload was removed = %d, want 0", n)
	}
}
