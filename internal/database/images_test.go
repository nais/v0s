package database_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/nais/v0s/internal/database"
	"github.com/nais/v0s/internal/database/databasetest"
	"github.com/nais/v0s/internal/v0s"
)

func TestDueSBOMFetches(t *testing.T) {
	ctx := context.Background()
	db := databasetest.New(t)

	ids := runImages(t, db, "c1", "due", "fetched", "missing-due", "failed-later", "unused")
	runImages(t, db, "c1", "due", "fetched", "missing-due", "failed-later")
	if err := db.StoreSBOM(ctx, ids["fetched"], []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if err := db.RecordSBOMFailure(ctx, ids["missing-due"], v0s.SBOMMissing, v0s.ImageFailureNone, "no attestation", time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := db.RecordSBOMFailure(ctx, ids["failed-later"], v0s.SBOMFailed, v0s.ImageFailureSBOMFetchTimeout, "timeout", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}

	images, err := db.DueSBOMFetches(ctx, 10)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, img := range images {
		got = append(got, fmt.Sprintf("%s %s %s", img.Name, img.SBOMState, img.Error))
	}
	slices.Sort(got)
	if want := []string{"due pending ", "missing-due missing no attestation"}; !slices.Equal(got, want) {
		t.Errorf("due %q, want %q", got, want)
	}
}

func TestStoreSBOMKeepsFirst(t *testing.T) {
	ctx := context.Background()
	db := databasetest.New(t)
	id := runImages(t, db, "c1", "img")["img"]

	for _, doc := range []string{"first", "second"} {
		if err := db.StoreSBOM(ctx, id, []byte(doc)); err != nil {
			t.Fatal(err)
		}
	}
	job, ok, err := db.NextScan(ctx, time.Now())
	if err != nil || !ok {
		t.Fatalf("NextScan = %t, %v, want a job", ok, err)
	}
	if got := string(job.SBOM); got != "first" {
		t.Errorf("SBOM = %q, want %q", got, "first")
	}
}

func TestDeleteUnusedImages(t *testing.T) {
	ctx := context.Background()
	db := databasetest.New(t)

	ids := runImages(t, db, "c1", "used", "unused")
	if err := db.StoreSBOM(ctx, ids["unused"], []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if err := db.StoreScan(ctx, ids["unused"], time.Now(), scanResult("CVE-1 pkg:x/a")); err != nil {
		t.Fatal(err)
	}
	runImages(t, db, "c1", "used")

	n, err := db.DeleteUnusedImages(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("deleted %d images, want 1", n)
	}
	got := queryStrings(t, db, `SELECT name FROM images ORDER BY name`)
	if want := []string{"used"}; !slices.Equal(got, want) {
		t.Errorf("images = %q, want %q", got, want)
	}
	if got := queryStrings(t, db, `SELECT vulnerability_id FROM findings`); len(got) != 0 {
		t.Errorf("findings of deleted image = %q, want none", got)
	}

	// A fetch or scan that was running when the image was deleted records nothing.
	if err := db.StoreSBOM(ctx, ids["unused"], []byte("{}")); err != nil {
		t.Errorf("StoreSBOM of deleted image: %v", err)
	}
	if err := db.StoreScan(ctx, ids["unused"], time.Now().Add(time.Hour), scanResult("CVE-1 pkg:x/a")); err != nil {
		t.Errorf("StoreScan of deleted image: %v", err)
	}
	if got := queryStrings(t, db, `SELECT name FROM images ORDER BY name`); !slices.Equal(got, []string{"used"}) {
		t.Errorf("images after storing for a deleted one = %q, want only used", got)
	}
}

// workloadImage returns a workload image for image name, with digest "sha256:"+name.
func workloadImage(environment, workload, name string) v0s.WorkloadImage {
	return v0s.WorkloadImage{
		Environment: environment,
		Team:        "team",
		Workload:    workload,
		Reference:   name + ":1",
		ImageName:   name,
		Digest:      "sha256:" + name,
	}
}

// runImages makes the named images the only ones in use in environment and returns all image IDs by name.
func runImages(t *testing.T, db *database.DB, environment string, names ...string) map[string]int64 {
	t.Helper()
	var ws []v0s.WorkloadImage
	for _, name := range names {
		ws = append(ws, workloadImage(environment, name, name))
	}
	if err := db.SyncWorkloadImages(context.Background(), environment, ws); err != nil {
		t.Fatal(err)
	}
	rows, err := db.Pool().Query(context.Background(), `SELECT name, id FROM images`)
	if err != nil {
		t.Fatal(err)
	}
	ids := map[string]int64{}
	var (
		name string
		id   int64
	)
	if _, err := pgx.ForEachRow(rows, []any{&name, &id}, func() error { ids[name] = id; return nil }); err != nil {
		t.Fatal(err)
	}
	return ids
}

// queryStrings returns the single text column of query's rows.
func queryStrings(t *testing.T, db *database.DB, query string, args ...any) []string {
	t.Helper()
	rows, err := db.Pool().Query(context.Background(), query, args...)
	if err != nil {
		t.Fatal(err)
	}
	got, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func exec(t *testing.T, db *database.DB, query string, args ...any) {
	t.Helper()
	if _, err := db.Pool().Exec(context.Background(), query, args...); err != nil {
		t.Fatal(err)
	}
}

func TestImageFailureReason(t *testing.T) {
	ctx := context.Background()
	db := databasetest.New(t)
	id := runImages(t, db, "dev", "img")["img"]
	image := func() v0s.Image {
		t.Helper()
		ws, _, err := db.ListWorkloads(ctx, database.WorkloadFilter{}, database.Page{})
		if err != nil || len(ws) != 1 || ws[0].Image == nil {
			t.Fatalf("ListWorkloads = %+v, %v", ws, err)
		}
		return *ws[0].Image
	}
	retry := time.Now().Add(time.Hour).Truncate(time.Microsecond)
	olderBinary := func(set string) {
		t.Helper()
		if _, err := db.Pool().Exec(ctx, `UPDATE images SET `+set+` WHERE id = $1`, id); err != nil {
			t.Fatal(err)
		}
	}
	v1 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	if img := image(); img.FailureReason != v0s.ImageFailureNone || !img.NextFetchAt.IsZero() {
		t.Errorf("pending: reason %q, next fetch %s; want none", img.FailureReason, img.NextFetchAt)
	}
	if err := db.RecordSBOMFailure(ctx, id, v0s.SBOMFailed, v0s.ImageFailureSBOMFetchTimeout, "timed out", retry); err != nil {
		t.Fatal(err)
	}
	if img := image(); img.FailureReason != v0s.ImageFailureSBOMFetchTimeout || !img.NextFetchAt.Equal(retry) {
		t.Errorf("fetch timed out: reason %q, next fetch %s; want timeout, %s", img.FailureReason, img.NextFetchAt, retry)
	}
	olderBinary(`error = 'registry unavailable'`)
	if img := image(); img.FailureReason != v0s.ImageFailureNone {
		t.Errorf("error replaced by an older binary: reason %q, want none", img.FailureReason)
	}
	if err := db.RecordSBOMFailure(ctx, id, v0s.SBOMMissing, v0s.ImageFailureNone, "no attestation", retry); err != nil {
		t.Fatal(err)
	}
	if img := image(); img.FailureReason != v0s.ImageFailureNone || !img.NextFetchAt.Equal(retry) {
		t.Errorf("missing: reason %q, next fetch %s; want none, %s", img.FailureReason, img.NextFetchAt, retry)
	}
	if err := db.StoreSBOM(ctx, id, []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if img := image(); img.FailureReason != v0s.ImageFailureNone || !img.NextFetchAt.IsZero() {
		t.Errorf("fetched: reason %q, next fetch %s; want none", img.FailureReason, img.NextFetchAt)
	}
	if err := db.RecordScanFailure(ctx, id, v1, "boom"); err != nil {
		t.Fatal(err)
	}
	if img := image(); img.FailureReason != v0s.ImageFailureScanFailed {
		t.Errorf("scan failed: reason %q, want %q", img.FailureReason, v0s.ImageFailureScanFailed)
	}
	if err := db.StoreScan(ctx, id, v1.Add(time.Hour), scanResult("CVE-A pkg:x/p1")); err != nil {
		t.Fatal(err)
	}
	if img := image(); img.FailureReason != v0s.ImageFailureNone || img.Error != "" {
		t.Errorf("scanned: reason %q, error %q; want both cleared", img.FailureReason, img.Error)
	}
	olderBinary(`failure_reason = 'scan_failed'`)
	if img := image(); img.FailureReason != v0s.ImageFailureNone {
		t.Errorf("stale reason without error = %q, want none", img.FailureReason)
	}
	olderBinary(`failure_reason = 'sbom_fetch_timeout', error = 'boom'`)
	if img := image(); img.FailureReason != v0s.ImageFailureNone {
		t.Errorf("fetch reason on a fetched image = %q, want none", img.FailureReason)
	}
}

func TestRecordSBOMFailureRejectsMismatchedReason(t *testing.T) {
	db := databasetest.New(t)
	id := runImages(t, db, "dev", "img")["img"]
	for _, tc := range []struct {
		state  v0s.SBOMState
		reason v0s.ImageFailureReason
	}{
		{v0s.SBOMMissing, v0s.ImageFailureSBOMFetchFailed},
		{v0s.SBOMFailed, v0s.ImageFailureNone},
		{v0s.SBOMFailed, v0s.ImageFailureScanFailed},
	} {
		if err := db.RecordSBOMFailure(context.Background(), id, tc.state, tc.reason, "x", time.Now()); err == nil {
			t.Errorf("state %q with reason %q accepted", tc.state, tc.reason)
		}
	}
}

func TestMigrateFailureReasons(t *testing.T) {
	db, url := databasetest.NewWithURL(t)
	ctx := context.Background()
	ids := runImages(t, db, "dev", "timed-out", "failed", "missing", "scan-failed", "scanned")
	if err := db.StoreSBOM(ctx, ids["scan-failed"], []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if err := db.StoreSBOM(ctx, ids["scanned"], []byte("{}")); err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, `
		ALTER TABLE images DROP COLUMN failure_reason, DROP COLUMN failure_error;
		ALTER TABLE workloads DROP COLUMN resolve_failure_reason;
		DELETE FROM schema_migrations WHERE version >= 4;
		UPDATE images SET sbom_state = 'failed', error = 'context deadline exceeded',
			sbom_next_attempt_at = '2026-01-01 01:00:00+00' WHERE name = 'timed-out';
		UPDATE images SET sbom_state = 'failed', error = 'registry unavailable' WHERE name = 'failed';
		UPDATE images SET sbom_state = 'missing', error = 'no attestation' WHERE name = 'missing';
		UPDATE images SET error = 'boom' WHERE name = 'scan-failed';`); err != nil {
		t.Fatal(err)
	}
	db.Close()
	if err := database.Migrate(ctx, url); err != nil {
		t.Fatal(err)
	}
	var unvalidated int
	if err := conn.QueryRow(ctx, `
		SELECT count(*) FROM pg_constraint
		WHERE conname IN ('images_failure_reason', 'workloads_resolve_failure_reason',
		                  'workloads_resolve_failure_reason_error')
		  AND NOT convalidated`).Scan(&unvalidated); err != nil {
		t.Fatal(err)
	}
	if unvalidated != 3 {
		t.Errorf("unvalidated failure reason constraints = %d, want 3", unvalidated)
	}
	if _, err := conn.Exec(ctx, `UPDATE images SET failure_reason = 'typo' WHERE name = 'timed-out'`); err != nil {
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.ConstraintName != "images_failure_reason" {
			t.Fatalf("updating invalid failure reason: %v", err)
		}
	} else {
		t.Fatal("invalid failure reason accepted")
	}
	got := map[string]string{}
	rows, err := conn.Query(ctx, `SELECT name, error, failure_reason, failure_error FROM images`)
	if err != nil {
		t.Fatal(err)
	}
	var name, rawError, reason, failureError string
	if _, err := pgx.ForEachRow(rows, []any{&name, &rawError, &reason, &failureError}, func() error {
		got[name] = rawError
		if reason != "" || failureError != "" {
			t.Errorf("%s: failure metadata = (%q, %q), want both empty", name, reason, failureError)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"timed-out":   "context deadline exceeded",
		"failed":      "registry unavailable",
		"missing":     "no attestation",
		"scan-failed": "boom",
		"scanned":     "",
	}
	for n, w := range want {
		if rawError, ok := got[n]; !ok || rawError != w {
			t.Errorf("%s: raw error %q (row found: %t), want %q", n, rawError, ok, w)
		}
	}
	var retryAt time.Time
	if err := conn.QueryRow(ctx, `SELECT sbom_next_attempt_at FROM images WHERE name = 'timed-out'`).Scan(&retryAt); err != nil {
		t.Fatal(err)
	}
	if want := time.Date(2026, 1, 1, 1, 0, 0, 0, time.UTC); !retryAt.Equal(want) {
		t.Errorf("retry time after migration = %v, want %v", retryAt, want)
	}
}
