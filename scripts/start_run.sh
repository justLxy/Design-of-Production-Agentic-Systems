#!/bin/sh
# Starts a run: writes HW3_RUN_ID into [run] id of the given config, stores the config in
# the agent-config ConfigMap and applies the agent Job.
#   HW3_RUN_ID=radicale-1 scripts/start_run.sh configs/radicale.toml
set -eu
: "${HW3_RUN_ID:?set HW3_RUN_ID}"
dir=$(mktemp -d)
sed "s/^id = .*/id = \"$HW3_RUN_ID\"/" "$1" > "$dir/config.toml"
kubectl create configmap agent-config --from-file="$dir/config.toml" \
  --from-literal=run_id="$HW3_RUN_ID" --dry-run=client -o yaml | kubectl apply -f -
rm -rf "$dir"
kubectl delete job agent --ignore-not-found --cascade=foreground
kubectl apply -f k8s/run/agent-job.yaml
