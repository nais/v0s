package grpcapi

import (
	"testing"

	"github.com/nais/v0s/internal/v0s"
)

func TestTimeoutMessages(t *testing.T) {
	for _, tc := range []struct {
		name string
		img  v0s.Image
		want string
	}{
		{"fetch timeout", v0s.Image{SBOMState: v0s.SBOMFailed, Error: v0s.TimeoutError}, sbomFetchTimeoutMessage},
		{"other fetch failure", v0s.Image{SBOMState: v0s.SBOMFailed, Error: "registry unavailable"}, "registry unavailable"},
		{"scan failure with timeout text", v0s.Image{SBOMState: v0s.SBOMFetched, Error: v0s.TimeoutError}, v0s.TimeoutError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := imageToProto(tc.img).GetError(); got != tc.want {
				t.Errorf("error = %q, want %q", got, tc.want)
			}
		})
	}
	if got := resolveErrorMessage(v0s.TimeoutError); got != resolveTimeoutMessage {
		t.Errorf("resolve timeout = %q, want %q", got, resolveTimeoutMessage)
	}
	if got := resolveErrorMessage("resolving x: unauthorized"); got != "resolving x: unauthorized" {
		t.Errorf("other resolve error = %q, want it unchanged", got)
	}
}
