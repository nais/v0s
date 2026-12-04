#!/usr/bin/env bash
# Export Nais workloads from Kubernetes as a naisapi-mock fixture (protojson ListWorkloadImagesResponse).
#
# Usage: export-workloads.sh CONTEXT[=ENVIRONMENT]...
#
# Writes to $OUTPUT, default .dev/workloads.json. The fixture holds real tenant data; keep it
# out of git.
#
# Each kube context becomes one environment, named after the context unless ENVIRONMENT is
# given. Namespaces are teams. The image is the one in the workload's Deployment or CronJob
# (main container, named after the workload), falling back to the Application/Naisjob spec.
# Like Nais API, nais-system is left out.
set -euo pipefail

if [ $# -eq 0 ]; then
  echo "usage: $0 CONTEXT[=ENVIRONMENT]..." >&2
  exit 2
fi

output=${OUTPUT:-.dev/workloads.json}
mkdir -p "$(dirname "$output")"
tmp=$(mktemp "$output.XXXXXX")
trap 'rm -f "$tmp"' EXIT

for arg in "$@"; do
  context=${arg%%=*}
  environment=${arg#*=}
  echo "exporting $context as $environment" >&2
  kubectl --context "$context" get applications.nais.io,naisjobs.nais.io,deployments.apps,cronjobs.batch \
    --all-namespaces --output json |
    jq --arg env "$environment" '
      def key: .metadata.namespace + "/" + .metadata.name;
      def main_image($containers; $name): first($containers[]? | select(.name == $name) | .image) // null;
      .items as $items
      | ($items | map(select(.kind == "Deployment" or .kind == "CronJob")
          | {key: key, value: main_image(.spec.template.spec.containers // .spec.jobTemplate.spec.template.spec.containers; .metadata.name)})
          | map(select(.value != null)) | from_entries) as $running
      | {
          environment: $env,
          workloads: [
            $items[]
            | select((.kind == "Application" or .kind == "Naisjob") and .metadata.namespace != "nais-system")
            | {teamSlug: .metadata.namespace, name: .metadata.name, image: ($running[key] // .spec.image // "")}
          ] | sort_by(.teamSlug, .name)
        }'
done | jq --slurp '{environments: .}' > "$tmp"

# Replace atomically: the mock reads the fixture on every sync.
mv "$tmp" "$output"
trap - EXIT
jq -r '.environments[] | "\(.environment): \(.workloads | length) workloads, \([.workloads[] | select(.image == "")] | length) without image"' "$output" >&2
echo "wrote $output" >&2
