-- failure_error is the error failure_reason was recorded with. The reason only counts while
-- error still equals it: an older binary changes error without touching either column.
ALTER TABLE images
    ADD COLUMN failure_reason text NOT NULL DEFAULT ''
        CONSTRAINT images_failure_reason
        CHECK (failure_reason IN ('', 'sbom_fetch_timeout', 'sbom_fetch_failed', 'scan_failed')),
    ADD COLUMN failure_error text NOT NULL DEFAULT '';

-- Fetch timeouts were recorded as the bare deadline error.
UPDATE images SET failure_reason = CASE
    WHEN sbom_state = 'failed' AND error = 'context deadline exceeded' THEN 'sbom_fetch_timeout'
    WHEN sbom_state = 'failed' THEN 'sbom_fetch_failed'
    WHEN sbom_state = 'fetched' AND error <> '' THEN 'scan_failed'
    ELSE ''
END, failure_error = error;

ALTER TABLE workloads ADD COLUMN resolve_failure_reason text NOT NULL DEFAULT ''
    CONSTRAINT workloads_resolve_failure_reason
    CHECK (resolve_failure_reason IN ('', 'invalid_reference', 'lookup_timeout', 'lookup_failed')),
    ADD CONSTRAINT workloads_resolve_failure_reason_error
    CHECK (resolve_failure_reason = '' OR resolve_error <> '');
