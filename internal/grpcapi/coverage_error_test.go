package grpcapi

import (
	"testing"
	"time"

	"github.com/nais/v0s/internal/database"
	"github.com/nais/v0s/internal/v0s"
)

func TestCoverageErrorsToProto(t *testing.T) {
	for _, tt := range []struct {
		name     string
		workload database.Workload
		want     string
	}{
		{"none", database.Workload{}, ""},
		{"invalid", database.Workload{ResolveFailureReason: v0s.ResolveFailureInvalidReference}, "The workload has no valid image reference."},
		{"timeout", database.Workload{ResolveFailureReason: v0s.ResolveFailureLookupTimeout}, "The image registry did not respond in time."},
		{"unknown reason", database.Workload{ResolveError: "internal registry URL"}, "Could not resolve the image reference."},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := workloadToProto(tt.workload).GetResolveError(); got != tt.want {
				t.Errorf("resolve error = %q, want %q", got, tt.want)
			}
		})
	}

	winterRetry := time.Date(2026, 12, 14, 13, 53, 53, 0, time.UTC)
	summerRetry := time.Date(2026, 7, 14, 13, 53, 53, 0, time.UTC)
	for _, tt := range []struct {
		name  string
		image v0s.Image
		want  string
	}{
		{"pending", v0s.Image{SBOMState: v0s.SBOMPending}, ""},
		{"scanned", v0s.Image{SBOMState: v0s.SBOMFetched, ScannedAt: winterRetry}, ""},
		{"fetch timeout in winter", v0s.Image{SBOMState: v0s.SBOMFailed, FailureReason: v0s.ImageFailureSBOMFetchTimeout, NextFetchAt: winterRetry}, "Timed out while fetching the SBOM. Another fetch can start at or after 2026-12-14 14:53 CET."},
		{"fetch failure", v0s.Image{SBOMState: v0s.SBOMFailed, Error: "internal registry URL"}, "Could not fetch the SBOM."},
		{"missing attestation in summer", v0s.Image{SBOMState: v0s.SBOMMissing, NextFetchAt: summerRetry}, "No SBOM attestation signed by a trusted identity was found. Another fetch can start at or after 2026-07-14 15:53 CEST."},
		{"scan failure", v0s.Image{SBOMState: v0s.SBOMFetched, Error: "internal scan details", NextFetchAt: winterRetry}, "Could not scan the image."},
		{"rescan failure", v0s.Image{SBOMState: v0s.SBOMFetched, Error: "internal scan details", ScannedAt: winterRetry}, "The latest scan failed. Findings are from the last successful scan."},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := imageToProto(tt.image).GetError(); got != tt.want {
				t.Errorf("image error = %q, want %q", got, tt.want)
			}
		})
	}
}
