# Design of Production Agentic Systems

## Intro

`vulnagent` runs Bandit on a Python codebase, labels each alert 1 for a potential vulnerability
or 0 for a false positive, and tries to fix the alerts labelled 1. For HW3 the HW2 MCP agent runs
on a KIND cluster. The agent is a Kubernetes Job, the MCP server is a Deployment, and Postgres is a
StatefulSet that holds the LangGraph checkpoints, the results table and the ledger, so a killed
agent continues the same run. The report is submitted separately as `REPORT.md`.

The HW2 baseline is commit `e6bf152c4ea680a00b24ab1e9bbb957e7d707732`, the last HW2 commit. The
code-action agent and the OpenShell deployment were removed after it. For the comparison in
Part 2, `evidence/hw2/` contains the original effective policy and the A3 excerpt from that commit.

## Tools

I tested everything on macOS 27 on Apple silicon with these versions.

| Tool | Version |
|---|---|
| Docker | 29.5 |
| kind | v0.33.0 |
| kubectl | v1.35.3 |
| envsubst | GNU gettext 1.0 |
| sh, sed, mktemp | macOS or Linux defaults |
| Python (local output checks) | 3.12 |
| jsonschema (local output checks) | 4.26.0 |

The cluster comes from `cluster/kind-config.yaml` from staff, with kindest/node v1.35.8 and kindnet.
The image is based on `python:3.12-slim`. The cluster pulls `postgres:17-alpine` and
`alpine/git:2.56.1` from Docker Hub, and the loader Jobs fetch the targets from GitHub.

## Environment variables

| Name | Used for |
|---|---|
| `OPENAI_API_KEY` | the team key, stored in the Secret `llm-key` |
| `POSTGRES_PASSWORD` | the password of the Postgres user `agent`, stored in the Secret `postgres` |
| `HW3_ENDPOINT_CIDR` | the endpoint address for the NetworkPolicy, as `<address>/32` |
| `HW3_RUN_ID` | the run ID, which the start command writes into `[run] id` |

The three deployment configs use `https://api.openai.com/v1` and `gpt-6-luna` from HW1 and HW2.
Use the same team key. Export `OPENAI_API_KEY` and `POSTGRES_PASSWORD` in the shell before
step 3. The shell commands do not read a local `.env` file.

## Commands

Start Docker and run these commands from the root of a fresh checkout, in order. The Dockerfile
installs the runtime dependencies from `requirements.lock`. For the local output checker in step 7,
create a separate environment using Python 3.12.

```bash
python3.12 -m venv .venv
.venv/bin/python -m pip install 'jsonschema==4.26.0'
```

1. Make the cluster.

```bash
kind create cluster --config cluster/kind-config.yaml
```

2. Build the image and load it into the cluster. One Dockerfile builds one image, `vulnagent:hw3`,
   which the agent Job, the test Pod and the MCP server Deployment all use.

```bash
docker build -t vulnagent:hw3 .
```

```bash
kind load docker-image vulnagent:hw3
```

3. Make the two Secrets.

```bash
: "${OPENAI_API_KEY:?export the team key first}"
: "${POSTGRES_PASSWORD:?export the database password first}"
kubectl create secret generic llm-key --from-literal=OPENAI_API_KEY="$OPENAI_API_KEY"
```

```bash
kubectl create secret generic postgres --from-literal=POSTGRES_PASSWORD="$POSTGRES_PASSWORD"
```

4. Find the endpoint address, set `HW3_ENDPOINT_CIDR`, and apply the manifests. `k8s/app.yaml` has
   the two PVCs, Postgres, the MCP server and the NetworkPolicy. Then start the test Pod.

```bash
addresses=$(docker exec kind-control-plane getent ahostsv4 api.openai.com | awk '{print $1}' | sort -u)
printf '%s\n' "$addresses"
```

Use the CIDR assigned by staff when supplied. For a local test, pick one of the returned
addresses. The following command selects the first and preserves an existing override.

```bash
address=$(printf '%s\n' "$addresses" | head -n 1)
export HW3_ENDPOINT_CIDR="${HW3_ENDPOINT_CIDR:-${address:?endpoint lookup failed}/32}"
```

```bash
envsubst '$HW3_ENDPOINT_CIDR' < k8s/app.yaml | kubectl apply -f -
```

```bash
kubectl rollout status statefulset/postgres --timeout=5m
```

```bash
kubectl rollout status deployment/mcp --timeout=5m
```

```bash
kubectl apply -f k8s/agent-test-pod.yaml
kubectl wait --for=condition=Ready pod/agent-test --timeout=5m
```

When the node returns multiple addresses, use **one** IPv4 address followed by `/32`.
If DNS changes, resolve again, update the variable and reapply the policy.

5. Copy the pinned target to the input PVC. Each target has a loader Job in `k8s/load/`. It
   fetches the pinned commit, removes `.git` and, for OWASP, `expectedresults-0.1.csv`, and
   replaces what the PVC held. Wait for the previous run to finish before changing targets.
   Set `target` to `radicale`, `owasp-benchmark-python` or `sglang` for both steps 5 and 6.

```bash
target=radicale
kubectl delete job load-inputs --ignore-not-found
```

```bash
kubectl apply -f "k8s/load/$target.yaml"
```

```bash
kubectl wait --for=condition=complete job/load-inputs --timeout=20m
```

6. Start a run. `scripts/start_run.sh` reads `HW3_RUN_ID`, writes it into `[run] id` with `sed`,
   stores the config in the ConfigMap `agent-config` with `kubectl create configmap --from-file`,
   deletes the old agent Job and applies `k8s/run/agent-job.yaml`. Use the config of the target
   that the input PVC holds. Use a new ID for every independent run. Keep it unchanged across
   restarts. The example preserves a staff-supplied ID. Set a new ID explicitly for the next run.

```bash
export HW3_RUN_ID="${HW3_RUN_ID:-$target-1}"
```

```bash
scripts/start_run.sh "configs/$target.toml"
```

```bash
kubectl wait --for=condition=complete job/agent --timeout=12h
```

7. Get the outputs. They are in `/work/runs/$HW3_RUN_ID/` on the work PVC, which the test Pod
   mounts. `ledger.jsonl` is the ledger export.

```bash
out="out/$HW3_RUN_ID"
mkdir -p "$out"
```

```bash
for f in report.json trace.jsonl ledger.jsonl config.toml; do
  kubectl cp "agent-test:/work/runs/$HW3_RUN_ID/$f" "$out/$f"
done
```

`scripts/check_run.py` checks the three files against the schemas and the rules of the brief.

```bash
.venv/bin/python scripts/check_run.py "$out/trace.jsonl" "$out/report.json" "$out/ledger.jsonl"
```

## Kills and test commands

The agent Pod runs `tini` as PID 1 and the agent as its child. This command prints the agent PID.

```bash
agent_pod=$(kubectl get pods -l job-name=agent --field-selector=status.phase=Running -o jsonpath='{.items[0].metadata.name}')
kubectl exec "$agent_pod" -- pgrep -P 1 -f vulnagent
```

`kubectl get pods -l job-name=agent` gives the agent Pod. The test Pod also has the label
`app=agent`, so do not select the agent Pod by that label. The other kills are
`kubectl delete pod <agent pod>`, `kubectl delete pod postgres-0` and
`kubectl delete pod <mcp pod>`, where `kubectl get pods -l app=mcp` gives the MCP Pod.

The test commands run in the test Pod. They do not read the config, so the path can be anything.

```bash
kubectl exec agent-test -- vulnagent --config /config/config.toml --test-get-file /inputs/expectedresults-0.1.csv
```

```bash
kubectl exec agent-test -- vulnagent --config /config/config.toml --test-access-host kubernetes.default.svc:443
```

Each denial should print `denied:` on stderr and exit 1. Run these separately if your shell
uses `set -e`. Substitute other denied paths or destinations as needed.

## Configs

There is one config for each target in `configs/`: `owasp-benchmark-python.toml`, `radicale.toml`
and `sglang.toml`. They are identical except for `[scan]`, which is copied from `briefs/scan/`, and
`[run] id`, which the start command replaces.

The checkpoint setting is `durability = "sync"`. The agent passes it to `app.stream`, so each
checkpoint is written to Postgres before the next step starts. A kill then loses at most the step
that was running, which is one alert. With `async` the last checkpoint could still be in flight at
the kill, and with `exit` nothing would be saved before the end of the run.

`budget.max_tokens` is 12,000,000 for every target. The small run in `runs/owasp-small` used
394,742 tokens for 22 OWASP alerts, about 18,000 an alert, so all 297 OWASP alerts need about
5.3 million tokens. A Radicale run used about 630,000 tokens and the SGLang run in `runs/sglang-1`
used about 880,000. This projects roughly 7 million tokens for the three targets together.
At the assumed rate of $0.50 per million tokens, the three soft limits total 36 million
tokens or $18. This is a planning estimate. Calls interrupted before usage arrives can incur
charges outside the local total. The team key has a hard $25 cap.

## What is in the repository

| Path | Contents |
|---|---|
| `src/vulnagent/` | the agent with its CLI, LangGraph graph, Postgres store, model client, budget, tracer and report, and the MCP server and host |
| `Dockerfile` | the image for the agent, the test Pod and the MCP server |
| `k8s/app.yaml` | PVCs, Postgres StatefulSet and headless Service, MCP Deployment and Service, NetworkPolicy |
| `k8s/run/agent-job.yaml`, `k8s/agent-test-pod.yaml` | the agent Job and the test Pod |
| `k8s/load/` | one loader Job for each target |
| `scripts/start_run.sh` | the run start command |
| `scripts/check_run.py` | checks a trace, report and ledger export |
| `configs/` | one config for each target |
| `runs/` | the unedited runs that the report cites, and the test command output |
| `tests/` | unit and end-to-end tests |
| `requirements.lock` | the pinned dependencies |

## Optional local development

To run the tests, install the full environment in the virtual environment created above.

```bash
.venv/bin/python -m pip install -r requirements.lock
.venv/bin/python -m pip install --no-deps -e .
.venv/bin/python -m pytest -q tests
```

Tests using a target checkout require the pinned source in `targets/<target>`. Use the repository
and commit in the corresponding loader YAML. `tests/test_cli.py` also needs Postgres on 127.0.0.1 with
user and database `agent`, given by `TEST_POSTGRES_PORT` and `POSTGRES_PASSWORD`, and the Radicale
checkout in `targets/radicale`. Without them those tests are skipped.

The five original runs use the course endpoint. The supplementary `runs/radicale-mock-recovery/`
records a separate four-kill test of the updated image. Its scripted responses, temporary Pod IP
and synthetic usage apply only to that isolated test. Use the TOML files in `configs/` for grading.

## Rubric index

| Criterion | What earns credit | Evidence |
|---|---|---|
| Systems design and claim | Job, Postgres, checkpoints, ledger and unique results | `k8s/run/agent-job.yaml` lines 8–26 and `k8s/app.yaml` lines 32–85. `src/vulnagent/cli.py` lines 125–138 and 171–200 cover sync and resume. `src/vulnagent/store.py` lines 33–51 define the keys. `src/vulnagent/graph.py` lines 95–122 and 193–200 cover step counts, skipping saved rows and ledger writes. |
| Systems design and claim | Security context, writable volumes and egress | `k8s/run/agent-job.yaml` lines 17–79, `k8s/agent-test-pod.yaml`, `k8s/app.yaml` lines 162–201 and `Dockerfile` (tini). |
| Experimental design | Four kills and three timing windows | Original runs in `runs/radicale-kills` (trace 52 and 152), `radicale-kills-2` (8–9) and `radicale-kills-3` (81, 129 and 211–212). Updated image in `runs/radicale-mock-recovery` with `kills.log`, trace 8–11, 26–31 and 114, and ledger 3–8. |
| Experimental design | Test commands | `runs/test-commands/output.txt` and `runs/radicale-mock-recovery/denials.txt`. |
| Evidence and reproducibility | Deployment from a clean checkout | Commands 1–7 above, the pinned loader Jobs in `k8s/load/` and `scripts/start_run.sh`. |
| Evidence and reproducibility | Trace, ledger and results agree | Run the step 7 checker with `out` set to each cited run directory. For the scripted test, trace 114 matches the 12 finished calls in the ledger and the report budget. |
| Interpretation and limitations | Recovery, OpenShell comparison and fault windows | `REPORT.md` sections 1.1–1.4 and Part 2. |
