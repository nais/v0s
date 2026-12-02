package reconcile

import (
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/nais/v0s/internal/database"
	"github.com/nais/v0s/internal/database/databasetest"
	"github.com/nais/v0s/internal/v0s"
	"github.com/prometheus/client_golang/prometheus"
)

func TestWorkloadMetrics(t *testing.T) {
	ctx := t.Context()
	db := databasetest.New(t)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	ws := []v0s.WorkloadImage{
		{Environment: "dev", Team: "a", Workload: "app", ImageName: "repo/app", Digest: "sha256:app"},
		{Environment: "dev", Team: "b", Workload: "app", ImageName: "repo/app", Digest: "sha256:app"},
		{Environment: "dev", Team: "a", Workload: "clean", ImageName: "repo/clean", Digest: "sha256:clean"},
		{Environment: "dev", Team: "a", Workload: "pending", ImageName: "repo/pending", Digest: "sha256:pending"},
		{Environment: "dev", Team: "a", Workload: "unresolved", ResolveError: "tag not found"},
		{Environment: "dev", Team: "a", Workload: "unscanned", ImageName: "repo/unscanned", Digest: "sha256:unscanned"},
		{Environment: "dev", Team: "a", Workload: "missing", ImageName: "repo/missing", Digest: "sha256:missing"},
		{Environment: "dev", Team: "a", Workload: "fetch-failed", ImageName: "repo/fetch-failed", Digest: "sha256:fetch-failed"},
		{Environment: "dev", Team: "a", Workload: "scan-failed", ImageName: "repo/scan-failed", Digest: "sha256:scan-failed"},
	}
	must(db.SyncWorkloadImages(ctx, "dev", ws))
	prod := ws[0]
	prod.Environment = "prod"
	must(db.SyncWorkloadImages(ctx, "prod", []v0s.WorkloadImage{prod}))
	images, err := db.DueSBOMFetches(ctx, 10)
	must(err)
	ids := map[string]int64{}
	for _, img := range images {
		ids[img.Name] = img.ID
	}
	version := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	findings := []v0s.Finding{
		{VulnerabilityID: "CVE-1", PURL: "pkg:npm/one@1", PackageKey: "pkg:npm/one", Severity: v0s.SeverityCritical},
		{VulnerabilityID: "CVE-1", PURL: "pkg:npm/two@1", PackageKey: "pkg:npm/two", Severity: v0s.SeverityCritical},
		{VulnerabilityID: "CVE-2", PURL: "pkg:npm/three@1", PackageKey: "pkg:npm/three", Severity: v0s.SeverityHigh},
		{VulnerabilityID: "CVE-3", PURL: "pkg:npm/four@1", PackageKey: "pkg:npm/four", Severity: v0s.SeverityMedium},
		{VulnerabilityID: "CVE-4", PURL: "pkg:npm/five@1", PackageKey: "pkg:npm/five", Severity: v0s.SeverityLow},
		{VulnerabilityID: "CVE-5", PURL: "pkg:npm/six@1", PackageKey: "pkg:npm/six", Severity: v0s.SeverityUnknown},
	}
	result := v0s.ScanResult{Findings: findings}
	for _, id := range []string{"CVE-1", "CVE-2", "CVE-3", "CVE-4", "CVE-5"} {
		result.Vulnerabilities = append(result.Vulnerabilities, v0s.Vulnerability{ID: id})
	}
	must(db.StoreSBOM(ctx, ids["repo/app"], []byte("sbom")))
	must(db.StoreScan(ctx, ids["repo/app"], version, result))
	must(db.StoreSBOM(ctx, ids["repo/clean"], []byte("sbom")))
	must(db.StoreScan(ctx, ids["repo/clean"], version, v0s.ScanResult{}))
	must(db.StoreSBOM(ctx, ids["repo/unscanned"], []byte("sbom")))
	must(db.StoreSBOM(ctx, ids["repo/scan-failed"], []byte("sbom")))
	must(db.RecordScanFailure(ctx, ids["repo/scan-failed"], version, "scan failed"))
	must(db.RecordSBOMFailure(ctx, ids["repo/missing"], v0s.SBOMMissing, "no attestation", time.Now()))
	must(db.RecordSBOMFailure(ctx, ids["repo/fetch-failed"], v0s.SBOMFailed, "fetch failed", time.Now()))

	reg := prometheus.NewPedanticRegistry()
	NewMetrics(reg, db, fakeScanner{})
	snapshot := func() map[string]float64 {
		t.Helper()
		families, err := reg.Gather()
		must(err)
		got := map[string]float64{}
		for _, family := range families {
			if !strings.HasPrefix(family.GetName(), "nais_workload_") {
				continue
			}
			if family.GetName() != "nais_workload_vulnerabilities" && family.GetName() != "nais_workload_vulnerabilities_kev" {
				t.Fatalf("unexpected workload metric %q", family.GetName())
			}
			for _, metric := range family.GetMetric() {
				labels := map[string]string{}
				for _, label := range metric.GetLabel() {
					labels[label.GetName()] = label.GetValue()
				}
				severity := labels["severity"]
				if family.GetName() == "nais_workload_vulnerabilities_kev" {
					severity = "KEV"
				}
				key := strings.Join([]string{labels["environment"], labels["team"], labels["workload"], severity}, "/")
				got[key] = metric.GetGauge().GetValue()
			}
		}
		return got
	}
	want := map[string]float64{}
	set := func(workload string, counts [5]float64, kev *float64) {
		for i, severity := range []string{"CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"} {
			want[workload+"/"+severity] = counts[i]
		}
		if kev != nil {
			want[workload+"/KEV"] = *kev
		}
	}
	check := func() {
		t.Helper()
		if got := snapshot(); !maps.Equal(got, want) {
			t.Errorf("workload metrics = %v, want %v", got, want)
		}
	}
	for _, workload := range []string{"dev/a/app", "dev/b/app", "prod/a/app"} {
		set(workload, [5]float64{2, 1, 1, 1, 1}, nil)
	}
	set("dev/a/clean", [5]float64{}, nil)
	check()

	must(db.ReplaceKEV(ctx, []v0s.KEV{{CVE: "CVE-1", DateAdded: version}}))
	two, zero := float64(2), float64(0)
	for _, workload := range []string{"dev/a/app", "dev/b/app", "prod/a/app"} {
		set(workload, [5]float64{2, 1, 1, 1, 1}, &two)
	}
	set("dev/a/clean", [5]float64{}, &zero)
	check()

	_, err = db.SetSuppressions(ctx, "a", []database.NewSuppression{{
		SuppressionKey: database.SuppressionKey{
			Environment: "dev", Workload: "app", ImageName: "repo/app",
			Package: "pkg:npm/one", VulnerabilityID: "CVE-1",
		},
		State: "accepted_risk", Detail: "assessed",
	}}, "test")
	must(err)
	one := float64(1)
	set("dev/a/app", [5]float64{1, 1, 1, 1, 1}, &one)
	check()

	must(db.RecordScanFailure(ctx, ids["repo/app"], version.Add(time.Hour), "rescan failed"))
	check()

	must(db.SyncWorkloadImages(ctx, "prod", nil))
	for key := range want {
		if strings.HasPrefix(key, "prod/") {
			delete(want, key)
		}
	}
	check()

	ws[0].ImageName, ws[0].Digest = "repo/pending", "sha256:pending"
	must(db.SyncWorkloadImages(ctx, "dev", ws))
	for key := range want {
		if strings.HasPrefix(key, "dev/a/app/") {
			delete(want, key)
		}
	}
	check()

	ws[0].ImageName, ws[0].Digest = "repo/clean", "sha256:clean"
	must(db.SyncWorkloadImages(ctx, "dev", ws))
	set("dev/a/app", [5]float64{}, &zero)
	check()

	result.Findings = nil
	must(db.StoreScan(ctx, ids["repo/app"], version.Add(2*time.Hour), result))
	set("dev/b/app", [5]float64{}, &zero)
	check()
}
