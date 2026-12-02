package database_test

import (
	"reflect"
	"slices"
	"testing"

	"github.com/nais/v0s/internal/database"
	"github.com/nais/v0s/internal/v0s"
)

func TestWorkloadVulnerabilityCountsMatchOverview(t *testing.T) {
	db := newWorkloadOverviewFixture(t)
	overview, err := db.ListWorkloadOverview(t.Context(), database.WorkloadFilter{}, database.Page{}, database.FindingFilter{})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]database.WorkloadVulnerabilityCounts{}
	for _, o := range overview.Workloads {
		w := o.Workload
		if w.Image == nil || w.Image.SBOMState != v0s.SBOMFetched || w.Image.ScannedAt.IsZero() {
			continue
		}
		ref := database.WorkloadRef{Environment: w.Environment, Team: w.Team, Name: w.Name}
		want[ref.Environment+"/"+ref.Team+"/"+ref.Name] = database.WorkloadVulnerabilityCounts{
			Workload: ref, Severity: o.Counts.SeverityCounts, KEV: o.Counts.UniqueKEVVulnerabilityCount,
		}
	}

	counts, kevLoaded, err := db.ListWorkloadVulnerabilityCounts(t.Context())
	if err != nil || !kevLoaded {
		t.Fatalf("counts: kevLoaded=%v, err=%v", kevLoaded, err)
	}
	got := map[string]database.WorkloadVulnerabilityCounts{}
	for _, c := range counts {
		got[c.Workload.Environment+"/"+c.Workload.Team+"/"+c.Workload.Name] = c
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("counts = %+v\nwant overview %+v", got, want)
	}
	if _, ok := got["e1/a/clean"]; !ok || slices.ContainsFunc([]string{"e1/a/pending", "e1/a/scan-failed", "e1/a/unresolved"},
		func(k string) bool { _, ok := got[k]; return ok }) {
		t.Errorf("want only scanned workloads, including clean ones: %v", got)
	}

	exec(t, db, `DELETE FROM kev`)
	if _, kevLoaded, err := db.ListWorkloadVulnerabilityCounts(t.Context()); err != nil || kevLoaded {
		t.Errorf("without KEV catalog: kevLoaded=%v, err=%v", kevLoaded, err)
	}
}
