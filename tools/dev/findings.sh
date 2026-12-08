#!/usr/bin/env bash
# List findings from a local v0s by team and/or workload, as a table or JSON.
#
# Usage: findings.sh [--team T] [--workload W] [--env E] [--severity S[,S]] [--suppressed include|only]
#                    [--size N] [--json]
#
# The API needs team and environment for a workload; any you leave out are looked up
# from the workload name. ADDR overrides the v0s address (default localhost:50051).
set -euo pipefail

addr=${ADDR:-localhost:50051}
team='' workload='' env='' severities='' suppressed='' size=100 json=false

usage() {
  sed -n '4,5p' "$0" | sed 's/^# //' >&2
  exit 2
}

while [ $# -gt 0 ]; do
  case $1 in
    --team) team=${2:?}; shift 2 ;;
    --workload) workload=${2:?}; shift 2 ;;
    --env) env=${2:?}; shift 2 ;;
    --severity) severities=${2:?}; shift 2 ;;
    --suppressed) suppressed=${2:?}; shift 2 ;;
    --size) size=${2:?}; shift 2 ;;
    --json) json=true; shift ;;
    -h | --help) usage ;;
    *) echo "unknown argument: $1" >&2; usage ;;
  esac
done

call() { grpcurl -plaintext -d "$2" "$addr" "v0s.v1.VulnerabilityService/$1"; }

# Find the workload's team and environment if not given, and show its image status.
if [ -n "$workload" ]; then
  matches='[]' token=''
  while :; do
    page=$(call ListWorkloads "$(jq -nc --arg team "$team" --arg env "$env" --arg token "$token" \
      '{pageSize: 1000, pageToken: $token} + (if $team != "" then {team: $team} else {} end)
        + (if $env != "" then {environment: $env} else {} end)')")
    matches=$(jq -c --argjson acc "$matches" --arg name "$workload" \
      '$acc + [.workloads[]? | select(.name == $name)]' <<<"$page")
    token=$(jq -r '.nextPageToken // ""' <<<"$page")
    [ -n "$token" ] || break
  done
  case $(jq length <<<"$matches") in
    0) echo "no workload named $workload${team:+ in team $team}${env:+ in $env}" >&2; exit 1 ;;
    1) ;;
    *)
      echo "several workloads named $workload; add --team and/or --env:" >&2
      jq -r '.[] | "  --env \(.environment) --team \(.team)"' <<<"$matches" >&2
      exit 1 ;;
  esac
  team=$(jq -r '.[0].team' <<<"$matches")
  env=$(jq -r '.[0].environment' <<<"$matches")
  jq -r '.[0] | "\(.environment)/\(.team)/\(.name): \(.imageReference)\n  image: "
    + if .resolveError then "unresolved: \(.resolveError)"
      else (.image.status // "" | sub("IMAGE_STATUS_"; "") | ascii_downcase)
        + if .image.error then " (\(.image.error))" else "" end end' <<<"$matches" >&2
fi

request=$(jq -nc --arg team "$team" --arg env "$env" --arg workload "$workload" \
  --arg severities "$severities" --arg suppressed "$suppressed" --argjson size "$size" '
  def opt($k; $v): if $v != "" then {($k): $v} else {} end;
  {
    pageSize: $size,
    filter: (opt("team"; $team) + opt("environment"; $env) + opt("workload"; $workload)
      + (if $severities != "" then {severities: ($severities | ascii_upcase | split(",") | map("SEVERITY_" + .))} else {} end)
      + (if $suppressed != "" then {suppressed: ("SUPPRESSED_FILTER_" + ($suppressed | ascii_upcase))} else {} end)),
    orderBy: {field: "FIELD_SEVERITY", direction: "DIRECTION_DESC"}
  }')
response=$(call ListFindings "$request")

if $json; then
  echo "$response"
  exit
fi

jq -r '
  ["ENV", "TEAM", "WORKLOAD", "SEVERITY", "VULNERABILITY", "PACKAGE", "INSTALLED", "FIXED", "KEV"],
  (.findings[]? | [
    .workload.environment, .workload.team, .workload.name,
    (.severity | sub("SEVERITY_"; "")), .vulnerabilityId, .packageKey,
    .installedVersion, (.fixedVersion // "-"), (if .knownExploited then "yes" else "" end)
  ])
  | @tsv' <<<"$response" | column -t -s $'\t'
count=$(jq '.findings | length' <<<"$response")
if jq -e '.nextPageToken' <<<"$response" >/dev/null; then
  echo "$count findings shown, more exist; raise --size or add filters" >&2
else
  echo "$count findings" >&2
fi
