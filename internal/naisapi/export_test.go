package naisapi

import (
	"testing"
	"time"
)

// SetResolveTimeout shortens the registry lookup timeout for the duration of the test.
func SetResolveTimeout(t *testing.T, d time.Duration) {
	old := resolveTimeout
	resolveTimeout = d
	t.Cleanup(func() { resolveTimeout = old })
}
