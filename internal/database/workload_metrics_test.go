package database_test

import (
	"reflect"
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
	want := map[database.WorkloadRef]database.WorkloadVulnerabilityCounts{}
	for _, o := range overview.Workloads {
		w := o.Workload
		if w.Image == nil || w.Image.SBOMState != v0s.SBOMFetched || w.Image.ScannedAt.IsZero() {
			continue
		}
		ref := database.WorkloadRef{Environment: w.Environment, Team: w.Team, Name: w.Name}
		want[ref] = database.WorkloadVulnerabilityCounts{
			Workload: ref, Severity: o.Counts.SeverityCounts, KEV: o.Counts.UniqueKEVVulnerabilityCount,
		}
	}
	if _, ok := want[database.WorkloadRef{Environment: "e1", Team: "a", Name: "clean"}]; !ok {
		t.Fatalf("fixture lacks the scanned clean workload: %v", want)
	}

	counts, kevLoaded, err := db.ListWorkloadVulnerabilityCounts(t.Context())
	if err != nil || !kevLoaded {
		t.Fatalf("counts: kevLoaded=%v, err=%v", kevLoaded, err)
	}
	got := map[database.WorkloadRef]database.WorkloadVulnerabilityCounts{}
	for _, c := range counts {
		got[c.Workload] = c
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("counts = %+v\nwant overview %+v", got, want)
	}

	exec(t, db, `DELETE FROM kev`)
	if _, kevLoaded, err := db.ListWorkloadVulnerabilityCounts(t.Context()); err != nil || kevLoaded {
		t.Errorf("without KEV catalog: kevLoaded=%v, err=%v", kevLoaded, err)
	}
}
