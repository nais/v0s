# Operations

## Building and publishing

Mise owns build, checks and generation; see `mise tasks`. The Dockerfile builds a
static Go binary and runs it as UID/GID 65532 in `scratch`, with only the binary,
CA certificates and writable cache/temp directories. The build image is pinned
by digest. `mise run build:image` builds `v0s:local` for Linux/amd64 without pushing.
The deployment still needs writable cache and temporary volumes when using a
read-only root filesystem.

[CI](../.github/workflows/main.yaml) runs checks and race-enabled tests against
PostgreSQL 18, verifies generated code, and builds PR images without publishing.
Checks have separate Actions steps; vet, staticcheck and tests run sequentially
rather than competing for runner resources. `mise run check` uses the same order.
Tests disable built-in vet because the full vet check runs separately.
Tests, vet and staticcheck run explicitly in both the root and `api/` Go
modules. CI also tests the client with Go 1.26.11 and automatic toolchain
upgrades disabled. `mise run build` builds both modules, and `mise run generate`
regenerates the public client and the vendored Nais API client; CI requires no
generated-file changes. After checks pass on `main`, a separate job publishes
an `api/v*` Git tag if the client module or public contract differs from the
last client release. It starts at `api/v0.3.0` and increments minor versions
automatically, independently of image/chart publication and deployment.
Release jobs are serialized; reruns and older commits do not duplicate releases.
A later green main build retries any unpublished client changes.
See [Go client](../README.md#go-client).
Pushes to `main` publish to
`europe-north1-docker.pkg.dev/nais-io/nais/images/v0s` through
`nais/platform-build-push-sign`, including an SBOM attestation and signing.
The same job packages and pushes the OCI Helm chart to
`oci://europe-north1-docker.pkg.dev/nais-io/nais/feature/v0s`, using the image
version for both the chart version and `appVersion`. After publication,
`nais/fasit-deploy` assigns that version to `ci-nais` management and waits for
success before assigning all management environments. A failed or timed-out
CI deployment stops the wider rollout.

Image and chart publication require infrastructure outside this repo:

- `gh-v0s@nais-io.iam.gserviceaccount.com` with
  `roles/artifactregistry.writer` on the `nais` GAR repository.
- GitHub Workload Identity Federation allowing `nais/v0s` to impersonate that
  account with `roles/iam.workloadIdentityUser`. The existing
  `nais/nais-io-terraform-modules` service-account map can express this as
  `gh-v0s = "v0s"`.
- The organization secret `NAIS_IO_WORKLOAD_IDENTITY_PROVIDER` available to this
  GitHub repository. No service-account key is needed.

This publishing identity is separate from the workload's runtime identity and
registry-read permissions. The management module in `nais-terraform-modules`
provisions `v0s-sa` and passes its email to Fasit; no runtime email is configured
manually. This does not change the publishing account.

## API compatibility

`ListWorkloadsResponse.total_count` and the overview count query have been removed.
The field number and name are reserved. Before merging or deploying this change,
deploy [nais/api#670](https://github.com/nais/api/pull/670) to all affected tenants:
older Nais API clients use field presence to detect overview support, including
on empty pages. The updated client accepts responses both with and without the
field. Rolling back to an older client requires restoring a compatible v0s version
first. This does not concern totals returned by `ListVulnerabilities` or other
operations. Workload selection, counts per workload and continuation tokens are
unchanged.

The unused, deprecated `WorkloadOrderBy` protobuf message has been removed.
No RPC used it, and its former fields were already reserved. This removes the
generated Go type, not any supported sorting behavior.

## Helm deployment

The [chart](../charts/README.md) deploys v0s into the management namespace. Its
`Feature.yaml` requires `nais-api`, `nais-netpols-management`, `cloudnative-pg`,
`fqdn-policy` and `monitoring-crds`. Nais API is the required, sole inventory
source, not an optional integration or a Helm subchart. The feature dependency
does not replace verification of the `Workloads.ListImages` gRPC contract.

New installs provision PostgreSQL through the shared `nais-postgresql` Helm
subchart, not a separate Fasit assignment. The pinned version is 0.2.2. It creates
`v0s-db`; CNPG's `v0s-db-app.uri` is reserved for the migration init container.
The main container uses the separate `v0s-db-appuser.uri` read/write role.
The shared chart provisions both the role and its retained password Secret;
v0s does not duplicate credential generation. Upgrades retain its password.
The pinned dependency is bundled in the
published chart. `nais-netpols-management` supplies namespace-wide DNS and
Kubernetes API egress; v0s needs no API-server or Service-IP CIDR inputs. The
default is three PostgreSQL instances with 10Gi per instance and required node
anti-affinity. Review sizing and eligible nodes before rollout.

For a tenant-specific memory change, set `postgresql.resources.requests.memory`
and `postgresql.resources.limits.memory` on that tenant's v0s management feature
assignment. The defaults remain `256Mi` and `512Mi` per database instance.
These settings do not change the v0s application container or an independently
managed database. Check capacity on eligible nodes and plan for a possible
rolling restart or switchover before applying the override.

To retain an existing independent database, set `postgresqlEnabled=false` and
keep `database.clusterName` unchanged. That mode creates no Cluster and does
not adopt or replace the existing database. Prepare its runtime read/write role
and Secret in the owning release first; the owner Secret remains available only
to the migration init container. This upgrade preserves databases and assessments,
including the pilot; no database reset is part of the rollout.

Managed databases default to `postgresql.keep=true`, retaining the Cluster on
uninstall but not its chart-owned NetworkPolicies. Retention is not protection
against direct or namespace deletion. Backups are disabled in v0s's defaults:
configure and verify recovery separately before
production use. See the chart README for the lifecycle and adoption caveats.

Apply the management module's v0s identity resources through Atlantis before
assigning the chart. The module creates `v0s-sa`, grants
Artifact Registry reader in the management project, binds Workload Identity to
`nais-system/v0s`, and publishes `v0s_serviceaccount_email`. Fasit computes the
chart's `serviceAccountEmail` from this value. Use release `v0s` in `nais-system`;
other names need corresponding identity bindings. There are no Kubernetes API
permissions or service-account keys. Additional private registries may need
separate read grants. Set trusted GitHub organizations and review the
HTTPS egress allowlist for the tenant. See the chart README for rendering and
packaging commands. CI publishes the chart after the signed image, then creates
Fasit assignments for `ci-nais` management first, with a wait for success, and
then all management environments.

## Runtime configuration

Configuration is read from environment variables by [`cmd/v0s`](../cmd/v0s/main.go).
Run `v0s migrate` with the owner's `DATABASE_URL` before starting the service;
it needs no inventory, registry or scanner configuration. Normal startup uses
the read/write user's URL and checks the schema version without migrating.
The chart handles both commands and keeps owner credentials out of runtime.
Its `Recreate` strategy stops old replicas before migrations, with deliberate
application downtime while the new pod starts.
Fasit also uses Helm's `--atomic` rollback, which does not undo database changes.
Before the first incompatible upgrade, verify a safe rollback revision with
the old app recorded at zero replicas, or arrange an upgrade without automatic
rollback; scaling only the live Deployment is insufficient. Follow the
[upgrade procedure](../charts/README.md#upgrading-an-existing-deployment).

| Variable | Required / default |
|---|---|
| `DATABASE_URL` | Required: PostgreSQL connection URL |
| `NAIS_API_GRPC_ADDRESS` | Required: Nais API's internal gRPC address |
| `GITHUB_ORGANIZATIONS` | Required: comma-separated organizations whose workflow signatures are accepted |
| `ATTESTATION_ALLOWED_EMAIL_DOMAINS` | Empty: comma-separated email domains whose personal keyless signatures are also accepted |
| `ATTESTATION_EMAIL_ISSUER` | `https://accounts.google.com`: OIDC issuer of those email identities |
| `LISTEN_ADDR` | `:50051` (plaintext gRPC, with reflection) |
| `PROBE_ADDR` | `:8080` (HTTP probes and metrics) |
| `TRIVY_DB_DIR` | `/var/cache/v0s/trivy-db` |
| `TRIVY_DB_REPOSITORIES` | Comma-separated fallback order; default `mirror.gcr.io/aquasec/trivy-db:2,ghcr.io/aquasecurity/trivy-db:2` |

Nais API must expose a wire-compatible `Workloads.ListImages`; the client schema
is vendored in [`third_party/naisapi`](../third_party/naisapi/workloads.proto).
Deploy a compatible Nais API before a v0s build that requires it.

The process needs writable storage for the Trivy cache and Sigstore's trust root
under `$HOME/.sigstore`. Registry credentials use the default, Google and GitHub
keychains. Egress must cover the workload registries and their authentication and
redirect hosts, the configured Trivy DB registries, Sigstore, FIRST EPSS and CISA
KEV. A blocked attestation lookup is an error, not evidence that no SBOM exists.

## Simplified public contract

The 2026-11-17 source change simplifies the
[gRPC contract](../proto/v0s/v1/v0s.proto). It is not a deployment or an
implementation of the proposed GraphQL layer in Nais API.

- Read filters take one `team`, or no team for tenant-wide reads. A `workload`
  filter requires `team` and `environment`; `ListWorkloads` now accepts that
  workload filter too. Requests carrying the removed `teams` field fail with
  `InvalidArgument` rather than silently becoming tenant-wide.
- Findings and advisory details expose `known_exploited`, and the finding filter uses
  `only_known_exploited`. CISA KEV is the documented source: false means not
  listed in that catalog, not proof of no exploitation. A valid KEV catalog is
  nonempty and replaced atomically.
  Until one is stored, `ListFindings`, `GetVulnerability` for a known ID, and
  KEV-filtered `CountFindings` fail with `Unavailable`. Absence of a catalog is
  not `false` or zero findings. Ordinary counts, inventory and suppressions do
  not depend on KEV.
- A failed feed refresh retains the last catalog. EPSS and KEV refreshes are
  attempted independently, so an EPSS failure does not block the first KEV
  import. Feed age remains an operational concern, not a new client protocol.
- The public API no longer exposes finding title, raw fix status,
  source-severity matrices, advisory dates, KEV metadata, EPSS percentile or the
  scanner DB version. Internal source data and scan bookkeeping are retained.

CVSS is no longer returned or stored by v0s. Use the advisory links to look up
scores at the source. Clients that used the removed field must update to the
`github.com/nais/v0s/api` client and stop expecting scores.
Finding filters use `vulnerability_ids` for both single and multiple IDs or
aliases; there is no separate singular filter.
The removed field numbers and names from that contract remain reserved.

Migration 0003 drops the score column. The Deployment already stops the old
server before running migrations. Do not roll back to a binary that expects the
old schema after applying it; use a forward fix or restore a pre-migration
backup. Other advisory data and workload assessments are unchanged.

Migration 0004 adds image and workload failure reasons without backfilling
existing image rows. Existing errors and retry times are unchanged. Image
failure reasons stay unspecified until a later fetch or scan records a failure.
Workload resolve reasons stay unspecified until the next inventory sync, within
about a minute. An older binary refuses to start on the migrated schema, so roll
back as for 0003: forward fix or restore a backup. If an
older process is still running when the migration applies, a reason is only
returned while the image's error is the one it was recorded with, so a reason
that process left behind is not returned.

## Health and diagnostics

`GET /healthz` checks only database connectivity. It does not establish that
inventory sync, scanning or enrichment is working.

`GET /metrics` exposes:

- `v0s_images{sbom,scan}`: in-use images by SBOM and scan state against this
  replica's loaded DB; `scan` is `pending`, `current` or `failed` for fetched SBOMs.
- `v0s_trivy_db_version_timestamp_seconds` and `v0s_trivy_db_updates_total{result}`.
- `v0s_fetches_total{result}`, `v0s_scans_total{result}` and `v0s_scan_duration_seconds`.
- `v0s_enrichment_last_success_timestamp_seconds{feed}`: success on this replica,
  not a cluster-wide heartbeat.
- `v0s_inventory_syncs_total{result}` and
  `v0s_inventory_sync_last_success_timestamp_seconds`: completed sync attempts
  while holding the cluster lock, excluding shutdown cancellations. Skipping a
  held lock does not count as a success. The timestamp is 0 before first success.
- `nais_workload_vulnerabilities{environment,team,workload,severity}` and
  `nais_workload_vulnerabilities_kev{environment,team,workload}`: unique
  unsuppressed vulnerabilities per scanned workload, counted like the workload
  overview (highest severity per canonical ID). `severity` is `CRITICAL`,
  `HIGH`, `MEDIUM`, `LOW` or `UNKNOWN`, and all five are exported, with zeros.
  Workloads without a scanned image (pending, missing or failed SBOM, failed
  scan, unresolved reference) have no series, which is not the same as zero.
  The KEV series is absent until the KEV catalog is loaded. Labels differ from
  v13s (`workload_cluster`, `workload_namespace`, `workload_name`,
  `workload_type`, `UNASSIGNED`), so existing alerts must be rewritten.
- `v0s_workload_metrics_last_success_timestamp_seconds`: the counts above are
  refreshed every 5 minutes with a 1-minute query timeout, and a failed refresh
  keeps the previous values; alert on this timestamp to detect stale counts.
  Values lag new scans by up to 5 minutes, and new advisories by the next
  vulnerability DB update and rescan. Every replica refreshes its own copy, so
  read one replica, such as the one with the latest timestamp, rather than
  combining them with `sum` or `max`.
- `v0s_grpc_request_duration_seconds{method,code}` and Go/process metrics.
- `v0s_summary_phase_duration_seconds{operation,selector,phase,result}`: attempted
  database summary phases. `operation` is `get` or `batch`, `selector` is
  `omitted`, `empty` or `explicit`, and `result` is `ok` or `error` for that phase,
  not the whole request. No workload identities, SQL arguments or request IDs are
  labels. Registration happens once before starting the server and worker loops.
  Series appear only after a phase is attempted:
  - `prepare`: database-side selection/filter normalization and SQL construction,
    not protobuf decoding or RPC-handler validation.
  - `pool_acquire`: acquiring a shared-pool connection, including any connection
    creation/health checks; this is not pure queue wait.
  - `begin`: beginning the read-only repeatable-read transaction.
  - `kev_check`: executing and consuming the KEV availability query.
  - `aggregate`: executing the aggregate and consuming/scanning all result rows.
    This includes driver and database transport time, not just server execution.
  - `rollback`: transaction cleanup before returning the connection to the pool.
    Unexpected cleanup errors are logged and recorded, without replacing the
    original request result.

The RPC histogram wraps the unary handler, including database cleanup and
response construction, but excludes request decoding before interception and
response serialization/delivery afterwards. It does not distinguish selector
types, callers or individual requests. Summary phases do not measure other
database operations or background workers. Requests rejected before the database
summary method can appear in the RPC histogram without any phase observations;
invalid batch arguments are also rejected before phase timing.
An earlier phase failure skips later work except applicable cleanup. Do not add
phase means from different request cohorts, or treat a missing phase as zero.
Both histograms use default Prometheus buckets; around one second their p95s are
coarse estimates. Use sum/count deltas for windowed means.

### Tenant metrics

The chart ships two PodMonitors on the same `/metrics` endpoint. The management
cluster's Alloy ([`features/alloy`](https://github.com/nais/helm-charts/blob/main/features/alloy/templates/config.yaml)
in nais/helm-charts) routes them by the `nais.io/prometheus` label:

- `v0s` (`nais.io/prometheus: nais`): every metric above, written to the `nais`
  Mimir tenant. This is what the Grafana dashboard reads. Alloy selects every
  PodMonitor in `nais-system` not labelled `tenant`, so the `nais` value only
  makes the routing explicit.
- `v0s-tenant` (`nais.io/prometheus: tenant`): only `nais_workload_vulnerabilities`
  and `nais_workload_vulnerabilities_kev`, written to the `tenant` Mimir tenant
  so teams can alert on their own workloads. Alloy keeps only series with a
  non-empty `k8s_cluster_name`, which this chart sets: `environment` is copied
  to `k8s_cluster_name` and `team` to `namespace`, replacing the operator's
  `nais-system`. `environment` and `team` are kept, because the
  [Nais alerting guide](https://github.com/nais/doc/blob/main/docs/services/vulnerabilities/how-to/alert-on-vulnerabilities.md)
  tells teams to select on them. Tenant series are therefore
  `nais_workload_vulnerabilities{environment,team,k8s_cluster_name,namespace,workload,severity}`
  and `nais_workload_vulnerabilities_kev{environment,team,k8s_cluster_name,namespace,workload}`,
  plus the scrape's `job="nais-system/v0s-tenant"`, `pod` and `instance`.

A team's `PrometheusRule` is evaluated with an extra matcher,
`k8s_cluster_name="<the rule's cluster>"`, using the cluster's Fasit name. Alloy
overwrites any `k8s_cluster_name` matcher the rule sets itself, so a rule only
sees workloads in its own cluster. Where a cluster's Fasit name differs from its
Nais environment name, set `replaceEnvironmentNames` to the same value as
nais-api (`<cluster>:<environment>,...`; Nav: `dev:dev-gcp,prod:prod-gcp`) so
`k8s_cluster_name` carries the cluster name. Without it, rules in those clusters
match nothing. Grafana-managed alerts get no extra matcher. To check, compare
`count by (k8s_cluster_name) (up)` with
`count by (k8s_cluster_name) (nais_workload_vulnerabilities)` in the tenant
datasource.

Tenant series keep `pod` and `instance`, because each replica exports its own
copy and dropping them would make replicas collide. Do not `sum` across them:
that multiplies counts by the replica count. Aggregate away the replica first,
for example `max without (pod, instance) (nais_workload_vulnerabilities)`, and
note that replicas can briefly differ after a refresh.

Use loop logs as well as metrics to investigate stalled inventory, growing scan
backlogs, old DBs, failed fetches and enrichment failures. The API exposes
unresolved references, image status and errors; these are coverage information,
not a client-side freshness protocol.

## Grafana dashboard

[`grafana/v0s.json`](../grafana/v0s.json) follows the
[`nais/cli` example](https://github.com/nais/cli/tree/main/grafana): a
`dashboard.grafana.app/v1` resource, read-only in Grafana, with Git as the source.
In [management Grafana](https://monitoring.nais.io/d/v0s), select only the tenant's
`*-metrics` datasource, such as `nav-metrics` or `ssb-metrics`. NAV is the default.
All panels use `k8s_cluster_name="management"` and `job="nais-system/v0s"`;
there are no cluster, scrape-job or replica selectors. The tenant copies go
to the separate `tenant` Mimir tenant and carry `job="nais-system/v0s-tenant"`,
so they do not appear here.

The [handbook's Git Sync setup](https://handbook.nais.io/technical/observability/#grafana-dashboards)
requires this repository to be accessible to the `grafana-git-sync` GitHub App.
It syncs `grafana/` from the default branch. The file must be merged there before
it appears; no Helm ConfigMap or manual dashboard upload is needed. The two
inventory metrics also require a rollout of the updated binary.

Read the dashboard in this order:

1. **Serving and freshness:** scrape availability, last inventory sync, oldest
   loaded vulnerability DB, unloaded replicas, and independent EPSS/KEV sync ages.
2. **Images:** current state, backlog and missing/failed images. These three panels
   automatically use one replica with the newest loaded DB at the end of the
   selected time range, since all replicas count the same database. All image
   states use that same replica, including when DB versions differ. History
   before it started is unavailable. Counts are images, not workloads;
   unresolved image references are not included.
3. **Processing and dependencies:** fetch/scan outcomes, scan latency, sync
   outcomes, per-replica DB age and update checks, and enrichment age.
4. **gRPC and process:** requests, service errors, response codes, p95 latency,
   CPU, RSS, goroutines and uptime.

Yellow/red freshness thresholds are investigation aids, not alert rules or SLOs:
inventory 5m/15m, loaded DB age 48h/72h, enrichment 30h/48h. Inventory and feed
success timestamps are replica-local, so the dashboard takes the latest observed
success across live replicas. Restarting all replicas loses those observations,
not the stored inventory or feeds. An inventory success means the returned
snapshot was applied; it does not prove the upstream snapshot was complete.

No data is not rendered as a healthy zero. In particular, `/metrics` can respond
while the image collector fails its database query. Check logs if image panels
are empty while target availability is healthy. Most existing outcome counters
only create a result series after its first event; rates need at least two
scrapes. All rate panels use a 1m minimum interval for the chart's 1m scrape
cadence. Scan/fetch outcomes are counted before their database writes.

The service-error ratio counts `Unknown`, `Internal`, `Unavailable` and `DataLoss`.
Other non-OK codes, including cancellations and deadlines, remain visible in the
response-code panel. An idle method has no error percentage, not 0%. Process RSS
is not container memory headroom; use Kubernetes/CNPG metrics for resource limits,
OOMs, database replication and recovery.

## Retries and recovery

- Each image's registry and attestation operations receive a shared two-minute
  deadline, including bundle-to-legacy fallback. Fetches still run in batches of
  16, so a slow registry request can delay the next batch until its deadline.
  Credential resolution uses the service context: cached token sources must
  survive individual fetches. External credential helpers have their own timeout
  behavior and are not force-stopped by the per-image deadline.
- A fetch that hits the per-image deadline is a fetch timeout. The first one in
  a row is retried after a random delay of 3–5 minutes; a second one in a row
  waits 30 minutes. Deadlines inside the fetcher, such as a credential helper's,
  are ordinary failures.
- Other failed fetches and missing attestations are retried after 30 minutes.
  This also applies to rejected attestations classified as missing, so late
  attestations and signing-policy changes are checked sooner. Existing recorded
  retry times are unchanged by upgrades or restarts. Shutdown cancellation
  leaves the image due without recording a failure.
- The API exposes user-facing messages as image `error` or workload `resolveError`.
  An image message can include the earliest time that another SBOM fetch can
  start, shown in Norwegian local time (`Europe/Oslo`, CET or CEST) without
  seconds. It does not promise that the fetch will start at that time. Raw
  errors and failure codes stay internal to v0s.
- Failed loops retry after the shorter of their normal interval and 5 minutes.
- A recorded scan failure is not retried until a newer DB is loaded. Previous
  findings are kept; an already scanned image stays `SCANNED` with an error.
- A scan interrupted without a recorded outcome can be attempted three times per
  image/DB version, then is marked failed. A newer DB makes it eligible again.
- Restarting a replica does not clear recorded failures or force rescans.

Postgres is not disposable in production. Inventory, SBOMs and scan results can
be rebuilt from external sources; suppressions cannot. Back up the database and
verify recovery of the assessments. A caller's activity log is not a substitute.

## Workload-suppression upgrade

Schema changes now use forward migrations; do not reset a database to upgrade it.
`0002_workload_suppressions.sql` preserves old team/image assessments in
`legacy_suppressions` and copies them to each currently resolved workload with
the same team and image name. It preserves state, reason, actor and timestamp.
Unmatched or unresolved workloads receive no inferred assessment; their originals
remain in the legacy table for manual review. Migration runs once, transactionally.
Copied assessments are independent and should be reviewed in each workload's
context; the original decision did not distinguish those contexts.

Back up before upgrading and compare the old records, copied workload assessments
and unmatched originals afterwards. Inventory completeness at migration time
determines which assessments can be copied. Later syncs do not propagate legacy
assessments. Do not mix old and new binaries: stop old replicas before starting
the upgraded service, because old queries and writes lack workload scope. The
current chart enforces this for its Deployment and runs `v0s migrate` first;
stop any separately managed old pods before upgrading as well.
Update clients to supply environment and workload for set/delete calls;
requests missing them are rejected, and old suppression page tokens must be
discarded. Rolling back requires a coordinated schema/data recovery; old binaries
must not be pointed at the new schema.

## Validation and integration

Use the [verification checklist](verification.md) to record evidence for the
actual deployed build: finding discrepancies, multi-replica failures, recovery
and tenant-scale performance. Historical pilot results and local tests do not
establish that a current deployment has passed those checks. The comparison tool
still targets the old API; see [`tools/compare`](../tools/compare/README.md).

Known integration/security follow-ups:

- Attestation identity checks match the workflow certificate SAN, not the source
  repository owner. A public reusable workflow can make these differ; see the
  TODO in [`internal/attest`](../internal/attest/attest.go).
- Allowed email domains accept any address on the domain that the issuer has
  verified, such as a developer signing locally. This proves neither team
  membership nor current employment, and says nothing about how the image was
  built.
- Console assessment states still need mapping to v0s's three suppression states.
- Missing packages in source SBOMs limit coverage; a successful scan is not proof
  that every package or runtime binary was represented.
