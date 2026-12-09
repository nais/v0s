package grpcapi

import (
	"testing"
	"time"

	v0sv1 "github.com/nais/v0s/api/v0s/v1"
	"github.com/nais/v0s/internal/database"
	"github.com/nais/v0s/internal/v0s"
)

func TestFailureReasonsToProto(t *testing.T) {
	images := map[v0s.ImageFailureReason]v0sv1.ImageFailureReason{
		v0s.ImageFailureNone:             v0sv1.ImageFailureReason_IMAGE_FAILURE_REASON_UNSPECIFIED,
		v0s.ImageFailureSBOMFetchTimeout: v0sv1.ImageFailureReason_IMAGE_FAILURE_REASON_SBOM_FETCH_TIMEOUT,
		v0s.ImageFailureSBOMFetchFailed:  v0sv1.ImageFailureReason_IMAGE_FAILURE_REASON_SBOM_FETCH_FAILED,
		v0s.ImageFailureScanFailed:       v0sv1.ImageFailureReason_IMAGE_FAILURE_REASON_SCAN_FAILED,
	}
	for reason, want := range images {
		if got := imageToProto(v0s.Image{FailureReason: reason}).GetFailureReason(); got != want {
			t.Errorf("image reason %q = %s, want %s", reason, got, want)
		}
	}
	resolves := map[v0s.ResolveFailureReason]v0sv1.ResolveFailureReason{
		v0s.ResolveFailureNone:             v0sv1.ResolveFailureReason_RESOLVE_FAILURE_REASON_UNSPECIFIED,
		v0s.ResolveFailureInvalidReference: v0sv1.ResolveFailureReason_RESOLVE_FAILURE_REASON_INVALID_REFERENCE,
		v0s.ResolveFailureLookupTimeout:    v0sv1.ResolveFailureReason_RESOLVE_FAILURE_REASON_LOOKUP_TIMEOUT,
		v0s.ResolveFailureLookupFailed:     v0sv1.ResolveFailureReason_RESOLVE_FAILURE_REASON_LOOKUP_FAILED,
	}
	for reason, want := range resolves {
		if got := workloadToProto(database.Workload{ResolveFailureReason: reason}).GetResolveFailureReason(); got != want {
			t.Errorf("resolve reason %q = %s, want %s", reason, got, want)
		}
	}

	next := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	img := imageToProto(v0s.Image{SBOMState: v0s.SBOMFailed, Error: "boom", NextFetchAt: next})
	if !img.GetNextFetchAt().AsTime().Equal(next) || img.GetError() != "boom" {
		t.Errorf("image = %v, want next fetch %s and the raw error", img, next)
	}
	if imageToProto(v0s.Image{}).GetNextFetchAt() != nil {
		t.Error("next fetch set without a scheduled retry")
	}
}
