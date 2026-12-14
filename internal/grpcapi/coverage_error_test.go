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

	next := time.Date(2026, 12, 14, 15, 30, 0, 0, time.FixedZone("CET", 3600))
	for _, tt := range []struct {
		name  string
		image v0s.Image
		want  string
	}{
		{"pending", v0s.Image{SBOMState: v0s.SBOMPending}, ""},
		{"scanned", v0s.Image{SBOMState: v0s.SBOMFetched, ScannedAt: next}, ""},
		{"fetch timeout", v0s.Image{SBOMState: v0s.SBOMFailed, FailureReason: v0s.ImageFailureSBOMFetchTimeout, NextFetchAt: next}, "Timed out while fetching the SBOM. Another fetch can start at or after 2026-12-14 14:30:00 UTC."},
		{"fetch failure", v0s.Image{SBOMState: v0s.SBOMFailed, Error: "internal registry URL"}, "Could not fetch the SBOM."},
		{"missing attestation", v0s.Image{SBOMState: v0s.SBOMMissing, NextFetchAt: next}, "No SBOM attestation signed by a trusted identity was found. Another fetch can start at or after 2026-12-14 14:30:00 UTC."},
		{"scan failure", v0s.Image{SBOMState: v0s.SBOMFetched, Error: "internal scan details", NextFetchAt: next}, "Could not scan the image."},
		{"rescan failure", v0s.Image{SBOMState: v0s.SBOMFetched, Error: "internal scan details", ScannedAt: next}, "The latest scan failed. Findings are from the last successful scan."},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := imageToProto(tt.image).GetError(); got != tt.want {
				t.Errorf("image error = %q, want %q", got, tt.want)
			}
		})
	}
}
