package v0s

import (
	"context"
	"errors"
)

const (
	imageLookupTimeoutMessage = "The container registry did not respond in time while Nais was looking up the image. Nais will retry automatically."
	sbomFetchTimeoutMessage   = "We couldn't retrieve the software bill of materials (SBOM) for this image in time. Nais will retry automatically."
)

func WithDeadlineError(err, ctxErr error) error {
	if !errors.Is(ctxErr, context.DeadlineExceeded) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if err == nil {
		return ctxErr
	}
	return errors.Join(ctxErr, err)
}

func ImageLookupErrorMessage(err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return imageLookupTimeoutMessage
	}
	return err.Error()
}

func (i Image) SBOMFetchTimedOut() bool {
	return i.SBOMState == SBOMFailed && i.Error == context.DeadlineExceeded.Error()
}

func (i Image) ErrorMessage() string {
	if i.SBOMFetchTimedOut() {
		return sbomFetchTimeoutMessage
	}
	return i.Error
}
