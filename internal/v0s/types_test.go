package v0s_test

import (
	"context"
	"testing"
	"time"

	"github.com/nais/v0s/internal/v0s"
)

func TestImageStatus(t *testing.T) {
	scanned := time.Date(2026, 11, 1, 0, 0, 0, 0, time.UTC)
	tests := []struct {
		name string
		img  v0s.Image
		want v0s.ImageStatus
	}{
		{"not fetched", v0s.Image{SBOMState: v0s.SBOMPending}, v0s.ImagePending},
		{"no attestation", v0s.Image{SBOMState: v0s.SBOMMissing, Error: "none"}, v0s.ImageNoSBOM},
		{"fetch failed", v0s.Image{SBOMState: v0s.SBOMFailed, Error: "registry unavailable"}, v0s.ImageFailed},
		{"fetch timed out", v0s.Image{SBOMState: v0s.SBOMFailed, Error: v0s.TimeoutError}, v0s.ImageFailed},
		{"fetched, not scanned", v0s.Image{SBOMState: v0s.SBOMFetched}, v0s.ImagePending},
		{"scan failed", v0s.Image{SBOMState: v0s.SBOMFetched, Error: "bad sbom"}, v0s.ImageFailed},
		{"scanned", v0s.Image{SBOMState: v0s.SBOMFetched, ScannedAt: scanned}, v0s.ImageScanned},
		{"rescan failed", v0s.Image{SBOMState: v0s.SBOMFetched, ScannedAt: scanned, Error: "oom"}, v0s.ImageScanned},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.img.Status(); got != tt.want {
				t.Errorf("Status() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestTimeoutErrorMatchesRecordedRows(t *testing.T) {
	// Rows recorded before TimeoutError existed hold context.DeadlineExceeded's text.
	if v0s.TimeoutError != context.DeadlineExceeded.Error() {
		t.Errorf("TimeoutError = %q, want %q", v0s.TimeoutError, context.DeadlineExceeded.Error())
	}
}

func TestSBOMFetchTimedOut(t *testing.T) {
	tests := []struct {
		name string
		img  v0s.Image
		want bool
	}{
		{"fetch timed out", v0s.Image{SBOMState: v0s.SBOMFailed, Error: v0s.TimeoutError}, true},
		{"fetch failed otherwise", v0s.Image{SBOMState: v0s.SBOMFailed, Error: "registry unavailable"}, false},
		{"scan failed with same text", v0s.Image{SBOMState: v0s.SBOMFetched, Error: v0s.TimeoutError}, false},
		{"pending", v0s.Image{SBOMState: v0s.SBOMPending}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := tt.img.SBOMFetchTimedOut(); got != tt.want {
				t.Errorf("SBOMFetchTimedOut() = %v, want %v", got, tt.want)
			}
		})
	}
}
