SET LOCAL lock_timeout = '5s';

-- failure_error is the error failure_reason was recorded with. The reason only counts while
-- error still equals it: an older binary changes error without touching either column.
ALTER TABLE images
    ADD COLUMN failure_reason text NOT NULL DEFAULT '',
    ADD COLUMN failure_error text NOT NULL DEFAULT '',
    ADD CONSTRAINT images_failure_reason
        CHECK (failure_reason IN ('', 'sbom_fetch_timeout', 'sbom_fetch_failed', 'scan_failed')) NOT VALID;

ALTER TABLE workloads
    ADD COLUMN resolve_failure_reason text NOT NULL DEFAULT '',
    ADD CONSTRAINT workloads_resolve_failure_reason
        CHECK (resolve_failure_reason IN ('', 'invalid_reference', 'lookup_timeout', 'lookup_failed')) NOT VALID,
    ADD CONSTRAINT workloads_resolve_failure_reason_error
        CHECK (resolve_failure_reason = '' OR resolve_error <> '') NOT VALID;
