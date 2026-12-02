package reconcile

import (
	"context"
	"testing"
	"time"

	"github.com/nais/v0s/internal/database/databasetest"
	"github.com/nais/v0s/internal/v0s"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func TestWorkloadCollectorKeepsCountsAfterFailedRefresh(t *testing.T) {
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

	c := &workloadCollector{db: db}
	if err := c.refresh(ctx); err != nil {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if err := c.refresh(canceled); err == nil {
		t.Fatal("refresh with canceled context succeeded")
	}
	if n := testutil.CollectAndCount(c, "nais_workload_vulnerabilities"); n != 5 {
		t.Errorf("severity series = %d, want 5 kept from the last refresh", n)
	}
	if n := testutil.CollectAndCount(c, "nais_workload_vulnerabilities_kev"); n != 0 {
		t.Errorf("KEV series = %d, want none before the catalog is loaded", n)
	}
}
