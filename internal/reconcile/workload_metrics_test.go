package reconcile

import (
	"reflect"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/nais/v0s/internal/database/databasetest"
	"github.com/prometheus/client_golang/prometheus"
)

func TestWorkloadMetrics(t *testing.T) {
	ctx := t.Context()
	db, url := databasetest.NewWithURL(t)
	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	_, err = conn.Exec(ctx, `
		INSERT INTO images (id, name, digest, sbom_state, sbom, scanned_at) OVERRIDING SYSTEM VALUE VALUES
			(1, 'repo/app', 'sha256:app', 'fetched', '', now()),
			(2, 'repo/clean', 'sha256:clean', 'fetched', '', now()),
			(3, 'repo/pending', 'sha256:pending', 'fetched', '', NULL);
		INSERT INTO workloads (environment, team, name, image_reference, image_id) VALUES
			('dev', 'team', 'app', 'repo/app:1', 1),
			('dev', 'team', 'other', 'repo/app:1', 1),
			('dev', 'team', 'clean', 'repo/clean:1', 2),
			('dev', 'team', 'pending', 'repo/pending:1', 3);
		INSERT INTO vulnerabilities (id, db_version) VALUES ('CVE-1', now()), ('CVE-2', now());
		INSERT INTO findings (image_id, vulnerability_id, purl, package_key, installed_version, status, severity) VALUES
			(1, 'CVE-1', 'pkg:npm/one@1', 'pkg:npm/one', '1', 'affected', 'CRITICAL'),
			(1, 'CVE-1', 'pkg:npm/two@1', 'pkg:npm/two', '1', 'affected', 'CRITICAL'),
			(1, 'CVE-2', 'pkg:npm/three@1', 'pkg:npm/three', '1', 'affected', 'HIGH');
		INSERT INTO kev (cve, date_added, known_ransomware_campaign) VALUES ('CVE-1', current_date, false);
		INSERT INTO suppressions (team, environment, workload, image_name, package_key, vulnerability_id, state, detail, updated_by)
		VALUES ('team', 'dev', 'app', 'repo/app', 'pkg:npm/one', 'CVE-1', 'accepted_risk', 'assessed', 'test');
	`)
	if err != nil {
		t.Fatal(err)
	}

	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(&workloadCollector{db: db})
	families, err := reg.Gather()
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]map[string]float64{}
	for _, family := range families {
		for _, metric := range family.GetMetric() {
			labels := map[string]string{}
			for _, label := range metric.GetLabel() {
				labels[label.GetName()] = label.GetValue()
			}
			key := strings.Join([]string{labels["environment"], labels["team"], labels["workload"]}, "/")
			if got[key] == nil {
				got[key] = map[string]float64{}
			}
			severity := labels["severity"]
			if family.GetName() == "nais_workload_vulnerabilities_kev" {
				severity = "KEV"
			}
			got[key][severity] = metric.GetGauge().GetValue()
		}
	}
	want := map[string]map[string]float64{
		"dev/team/app":   {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0, "KEV": 1},
		"dev/team/other": {"CRITICAL": 2, "HIGH": 1, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0, "KEV": 2},
		"dev/team/clean": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "UNKNOWN": 0, "KEV": 0},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("workload metrics = %v, want %v", got, want)
	}
}
