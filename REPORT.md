# HW3 Report: the HW2 MCP Agent on Kubernetes

The agent from HW2 now runs as a Kubernetes Job on KIND. The MCP server is a Deployment that the
agent reaches over streamable HTTP, and Postgres is a StatefulSet. Postgres holds the LangGraph
checkpoints, the results table and the ledger. The README has the commands to deploy it.

The five original runs below used the HW1/HW2 endpoint before the recovery fixes in section 1.4.
Each folder contains the original `report.json`, `trace.jsonl`, `ledger.jsonl` and config.
The original kill runs also include `kills.log` and Pod logs in `logs/`.

| Run | Target | Kills | Result |
|---|---|---|---|
| `runs/owasp-small` | OWASP, `max_tokens` 400,000 | none | 22 alerts classified, then `budget_exhausted` |
| `runs/radicale-kills` | Radicale | process kill, MCP Pod delete, agent Pod delete, Postgres Pod delete | `completed`, 10 alerts |
| `runs/radicale-kills-2` | Radicale | MCP Pod delete | `completed`, 10 alerts |
| `runs/radicale-kills-3` | Radicale | process kill, agent Pod delete, Postgres Pod delete, MCP Pod delete | `completed`, 10 alerts |
| `runs/sglang-1` | SGLang | none | `completed`, 21 alerts |

`scripts/check_run.py` passes on all five runs. The original test output is in
`runs/test-commands/output.txt`. Section 1.4 reports a separate run with a scripted model.
The OWASP scan found all 297 alerts. Its small budget left 275 unclassified, so the full
OWASP model cost remains an estimate.

## Part 1: Deployment and recovery

### 1.1 How each kill is handled

A process kill and an agent Pod delete both end the agent process. The new process reads the same
config, so it has the same `[run] id`. It calls `PostgresSaver.setup()`, loads the latest
checkpoint of the thread `[run] id`, and writes a `resume` event with that checkpoint's ID and the
first alert that has no row in the results table. Then it connects to the MCP server again,
writes a new `discovery` event, and calls `app.stream(None, ...)` to continue from the checkpoint.
Each alert step saves its result before LangGraph saves the checkpoint. With
`durability="sync"`, the checkpoint must finish before the next step starts. If the result
commits just before the kill, the checkpoint can lag by one alert. The results table then
prevents the agent from repeating that alert.

The agent normally survives a Postgres or MCP Pod delete. Reconnecting in the same process
keeps the current attempt. A failed checkpoint write can require reloading a checkpoint in
that process. Only a new agent attempt adds a `resume` event.

#### Process kill

`kubectl exec <agent pod> -- kill -9 <agent pid>` kills the agent, `tini` exits with an error, and
the kubelet restarts the container in the same Pod because of `restartPolicy: OnFailure`.

- Between two alerts. After the checkpoint commits, its cursor selects the next alert.
  If only the result committed, the graph revisits the previous cursor and skips its saved row.
  A kill after the last trace event but before the row commits repeats that alert. A kill
  between model calls creates no additional open ledger row.
- During a tool call. The checkpoint after the previous alert loads, so the open alert is done
  again from the start, with all its model calls, tool calls and its patch. `set_alert` copies the
  open file from `/inputs` again, so a half finished edit in `/work` is thrown away. In the trace
  the `resume` event comes right after the `tool_request`.
- During a model call. The same checkpoint loads and the open alert is done again. The call has a
  `call_started` row and no `call_finished` row, so it stays as an open row. It gets no
  `model_call` event and is not counted in `used_tokens`. The provider may still charge it, so I
  count every open row as a possible charge with no record. The next call gets the next `call_id`,
  because the IDs are counted from the `call_started` rows of the run, so the ledger continues.

In `runs/radicale-kills` the first kill hit `call-00010` of the second alert. The trace ends that
attempt at line 51, and line 52 is the `resume` of attempt 2 with checkpoint
`1f1f761e-6dbc-6ade-8001-758d9a2fa034` and `next_alert_id` `radicale-hook-email-init-py-227-B324`,
two seconds after the kill. That alert was then done again from `call-00011`. `call-00010` is the
only open row of the run.

In `runs/radicale-kills-3` the first kill came between two alerts. A small loop in the agent
container ran `kill -9` as soon as the last trace line was the `remediation` event of the second
alert, line 80. The row of that alert was not written yet, so the `resume` at line 81 loaded
checkpoint `1f1f7634-86f4-6b04-8001-d5762fe54aae` from after the first alert, and
`next_alert_id` is the second alert again, `radicale-hook-email-init-py-227-B324`. The agent did
that alert again from line 83.

#### Agent Pod delete

`kubectl delete pod <agent pod>` makes the Job controller start a new Pod. The init container waits
for Postgres again, the new Pod mounts the same `work` PVC, and `/tmp` is a new empty `emptyDir`.
The Job counts the deleted Pod as a failure, and `backoffLimit` is 20. The checkpoint that loads,
the work that is done again and the ledger rules are the same as for a process kill at the same
point.

In `runs/radicale-kills` the third kill deleted the Pod during a `locate` call at trace line 151.
Line 152 is the `resume` of attempt 3, 13 seconds later in the new Pod, with checkpoint
`1f1f761f-9690-6c88-8003-df33ca06b08a` and the same alert, `radicale-sharing-files-py-208-B301`,
as `next_alert_id`.

In `runs/radicale-kills-3` the second kill deleted the Pod during `call-00023`. Line 129 is the
`resume` of attempt 3, 12 seconds later, with checkpoint `1f1f7635-6278-6f09-8002-069f7d514400`
and the same alert, `radicale-sharing-files-py-131-B301`. `call-00023` has only a `call_started`
row from attempt 2. It is the only open row of that run, and the next call, `call-00024`, is in
attempt 3.

#### Postgres Pod delete

`kubectl delete pod postgres-0` stops Postgres with a fast shutdown, and the StatefulSet starts a
new Pod on the same PVC, `data-postgres-0`, so the checkpoints, the results table and the ledger
are kept. In my runs the new Postgres accepted connections about two seconds after the delete. The
connection pool checks each connection before it uses it and opens new ones, and the ledger and
results writes retry with backoff for up to 15 minutes. If a connection failure interrupts
`app.stream`, the CLI waits for Postgres and checks the thread again. It calls
`app.stream(None, ...)` when a checkpoint exists. If the first write failed before committing,
the CLI resubmits the original scan state.

- Between two alerts. If the checkpoint write after an alert fails, the graph continues from the
  checkpoint before that alert. The alert step runs again, finds the alert's row in the results
  table and skips it, so no model call or tool call is repeated. If Postgres is gone before or
  after that write, the next ledger write just waits.
- During a tool call. The tool call does not use Postgres. The next ledger write waits and nothing
  is repeated.
- During a model call. The reply stays in memory, the `call_finished` write waits until Postgres is
  back, and then the `model_call` event is written. Nothing is repeated and no row stays open. If
  Postgres were gone for more than 15 minutes, the agent would exit with an error and restart like
  after a process kill during a model call.

In `runs/radicale-kills` the fourth kill deleted Postgres while `call-00047` was running. Its
`call_finished` row was written after Postgres came back, and its `model_call` event is trace line
246. `logs/agent-final-agent-pzjrr.log` has the two failed connection attempts of the pool. The run has no `resume` after
this kill. In `runs/radicale-kills-3` the third kill also came during a model call, `call-00040`,
in the middle of an alert. My script labels it as between two alerts, but the ledger shows the call
started before the delete and finished after it. The `model_call` event is line 212, and the run
has no `resume` after this kill either.

#### MCP Pod delete

`kubectl delete pod <mcp pod>` makes the Deployment start a new MCP Pod. The server uses stateless
HTTP and keeps the open run, its scope and the open alert in `/work/mcp-state.json`, so the new
Pod opens the same run and alert when it starts, without resetting the open file. The CLDK cache
is in the MCP Pod's `/tmp`, so the new Pod starts rebuilding the analysis in the background
when it restores the workspace. A CLDK call can wait for that rebuild.

- During a tool call. The old server can finish the call during shutdown. If the connection
  breaks, the host reconnects with backoff for up to 15 minutes and retries the call. The
  trace records one logical `tool_request` and one `tool_result` when that retry succeeds.
- During a model call or between two alerts. Nothing happens until the next MCP call, which
  connects again in the same way.
- An MCP reconnect keeps the agent's in-memory conversation. It can repeat tool work without
  reloading the graph checkpoint or adding another model call to the ledger.

In `runs/radicale-kills-2` the MCP Pod was deleted 0.3 seconds after the `locate` request at trace
line 8. `logs/agent-final-agent-v87vr.log` shows the lost connection and the retry, and the new
Pod's log starts with the restored run and alert. The result at line 9 came 41 seconds later,
because the new Pod built the CLDK analysis again. In `runs/radicale-kills` the delete came just
after the `rescan` at line 141 returned, and the next call, `set_alert` for the next alert, went to
the new Pod. In `runs/radicale-kills-3` the watcher targeted the `search` call at line 279.
It returned in about 64 ms at line 280. The delete log already reports 283 events, so these
timestamps cannot establish that the call was interrupted. The new Pod restored the run and
alert, and the agent logged no retry.

#### Which files survive

| Item | Process kill | Agent Pod delete | Postgres Pod delete | MCP Pod delete |
|---|---|---|---|---|
| checkpoints, results table, ledger | kept | kept | kept | kept |
| `/work`: trace, workspace copy, `mcp-state.json`, outputs | kept | kept | kept | kept |
| agent `/tmp` | kept | lost | kept | kept |
| MCP server `/tmp` with the CLDK cache | kept | kept | kept | lost |
| agent memory, with the conversation of the open alert | lost | lost | kept | kept |

The agent keeps nothing in `/tmp` that it needs after a restart. The trace is appended to and
flushed after every event, so it keeps everything from before the kill. If the kill cut a line in
half, the next start drops that partial line before it appends.

### 1.2 Checkpoint design

The graph state holds the capped alert list, a cursor, the run status and the reason it stopped.
The graph runs one alert per step and ends with a
finish step. The thread ID is `[run] id`, and the agent calls `setup()` at every start. On the
first start Bandit runs and the start state goes into the first checkpoint. On a resume the alert
list comes from the checkpoint, so Bandit does not run again. The conversation of an alert is not
in the checkpoint, so a restart in the middle of an alert does that alert again.

The setting is `durability="sync"`. Each checkpoint is written before the next step starts, so a
kill can require replaying at most one in-progress alert after the initial scan.

The updated agent computes `max_steps` consumption from the number of `call_started` rows
plus the number of `tool_request` events across attempts. An interrupted model call counts
as one step even if its token usage is unknown. Each recorded dispatcher refusal costs a
step too. When a batch reaches the limit after a successful `submit`, the agent keeps that
classification and stops before recording another request. The trace's `step` field numbers
all events, including routing and results, independently of this limit.

The results table has the key `(run_id, alert_id)`. The alert step writes the row when the alert
is finished, and the insert ignores a row that is already there. The step skips an alert that has
a row, and `report.json` is built from the table at the end of the run, so no `alert_id` appears
twice.

The ledger has these rules.

1. Before each model call the agent writes a `call_started` row with a new `call_id`, the alert,
   the attempt and the time.
2. After the reply it writes a `call_finished` row with the usage from the provider.
3. Only then does it write the `model_call` event with the same `call_id` and usage. The budget
   counts `input + output` over the `model_call` events, so `used_tokens` is also the sum over the
   `call_finished` rows.
4. If the agent died after step 2 and before step 3, the next start writes the missing
   `model_call` event with `"repaired": true` before its `resume` event.
5. An open row contributes zero to the local token total. The provider may have billed the
   request. The ledger is never reset, and the export in `ledger.jsonl` is ordered by time.

The five original runs have two open rows, `call-00010` in `runs/radicale-kills` and `call-00023` in
`runs/radicale-kills-3`. Both are model calls that a kill cut off. I count them as two possible
charges with unknown usage. The other three original runs have no open rows.

### 1.3 Fault windows the staff tests do not cover

- A kill before the first checkpoint, during the Bandit scan or the copy of the target to `/work`.
  The next start finds no checkpoint, scans again, deletes the half copy and copies again.
- A kill between the `call_finished` row and the `model_call` event. This is the repair in rule 4
  of the ledger. Only my unit tests reach it.
- Failure of the very first checkpoint write leaves no state to resume. A fault-injection
  test in `tests/test_graph.py` verifies the retry with the initial state. Later failures
  can occur after a result commits but before the cursor advances.
- The updated host reuses an MCP request ID across retries. Before an `edit`, the server
  records the ID, an argument digest and both file hashes in `/work/mcp-state.json`.
  If it stops before replacing the file, a retry can finish the write against the original
  hash. If only the reply was lost, the new hash lets it return the diff without another
  write. A third hash or different arguments cause a refusal. This record covers the open
  alert. A new `set_alert` resets the file and clears the record.
- Outages longer than the 15 minute retry windows, and more than 20 failures, which end the Job.
- Simultaneous failures and node loss. The server flushes each temporary file with `fsync`
  and replaces its destination atomically. The state and source files are separate writes.
  This protocol assumes the PVC survives a Pod restart. A single-node KIND cluster provides
  no independent copy if the node or its storage is lost.
- The cost of open rows. The provider may charge them and the ledger cannot say how much.

### 1.4 Recovery check after the fixes

The updated image ran on a second KIND cluster built from the staff configuration, using
kindnet and fresh volumes. The deployment used a clean copy of the project without the local
environment or target checkouts. The loader Jobs fetched the three pinned commits. Bandit
found 297 OWASP, 10 Radicale and 21 SGLang alerts, with the same ordered IDs as the original
reports. The OWASP loader also left the answer key out of the input volume.

The separate `runs/radicale-mock-recovery/` run used the full Radicale scan. A temporary Pod
served `mock.py` on TCP 443 over HTTP. For this run the endpoint rule allowed its single
Pod IP, the config pointed to that Pod, and the Secret held a dummy key. The script requested
`locate` once and then submitted label 0 on every classification. This checks recovery and
accounting. The scripted labels and usage carry no information about model accuracy or cost.

| Fault | Observed result in this run |
|---|---|
| MCP Pod deleted during `locate` | Trace lines 8–9 show one request and one successful result about 48 seconds apart. `previous.log` records the connection loss and retry. |
| Postgres Pod deleted during model call 2 | The delete in `kills.log` falls between ledger lines 3–4. The agent recorded the reply at trace line 11 in attempt 1. |
| Agent process killed after the second alert's last event | After trace line 26, the same Pod restarted its container once. Line 27 resumes from the first alert's checkpoint and repeats the second alert because its result had yet to commit. |
| Agent Pod deleted during model call 4 | The new Pod resumed at line 31 with the same checkpoint and second alert. Ledger line 7 stays open. Line 8 starts `call-00005` in attempt 3. |

The Job completed with one run ID, ten unique rows and a single terminal event at line 114.
The 25 ledger records represent 13 starts and 12 replies, totaling 25,200 synthetic tokens.
The exported results and ledger matched the Postgres tables. Both resume checkpoint IDs
existed in Postgres, and the next alert on each resume matched the first subsequent triage.
The open mock request incurred no charge. The test Pod's controls and denials are in
`denials.txt`. Edit replay, the step limit and first-checkpoint failure have separate regression
tests in `tests/test_server.py`, `tests/test_mcp_host.py` and `tests/test_graph.py`.

## Part 2: Kubernetes compared with the HW2 OpenShell sandbox

### 2.1 File denial and host denial

In Kubernetes the agent's root file system is the image, mounted read-only, and the agent runs as
UID 1000 with no capabilities. Normal file permissions denied access to a root-only file.
`--test-get-file /etc/shadow` printed `denied: EACCES`. The Pod can read permitted files from
the image and its mounts. The loader removes the OWASP
answer key before it copies the target to `/inputs`, and the agent copies only the allowed folders
to `/work`, so `--test-get-file` on `/inputs/expectedresults-0.1.csv` and
`/work/expectedresults-0.1.csv` printed `denied: ENOENT`. The service account token is not mounted
either. Inside the volumes the MCP server still decides which files a tool can read or write, as
in HW2.

Host denial comes from the NetworkPolicy `agent-egress`. It allows the agent Pods to reach only
the MCP Pods on TCP 8000, Postgres on TCP 5432, kube-dns on port 53 and the endpoint address on
TCP 443. kindnet drops every other packet, so a connection times out.
`--test-access-host` printed `denied: TIMEOUT` for `example.com:443`,
`kubernetes.default.svc:443`, `8.8.8.8:53` and `172.66.0.243:443`, which is the second address of
api.openai.com. The allowed address `162.159.140.245:443` and `postgres:5432` connected. Before
that, the deny-all check from the brief failed with a DNS error, so kindnet enforces the policy.

In HW2 the OpenShell sandbox used Landlock for files and a proxy for the network.
The code ZIP includes two sources from baseline commit `e6bf152`. The file
`evidence/hw2/effective-policy.txt` is the original `runs/mcp-owasp/effective-policy.txt`.
Lines 10–52 show the file and network rules. Landlock had
`hard_requirement` and gave the sandbox a list of read-only and writable paths. `/target` was not
in the list, only `/target/testcode`, `/target/helpers`, `/target/app.py` and the other target
folders, so the answer key was in the image but could not be opened. Writes were allowed only in
`/sandbox`, `/tmp` and `/dev/null`. The OpenShell proxy allowed `api.openai.com:443` with
`protocol: rest` for the listed binary `/usr/local/bin/python3.12`. The HW2 report's section A3
(`evidence/hw2/access-rules.md`) records that a child interpreter inherited network access.
After detaching the CodeAct kernel and using an unlisted interpreter copy, the tests showed
denials for both api.openai.com and example.com.

### 2.2 What the HW2 sandbox guaranteed that this deployment does not

- The proxy could restrict the host name, port, protocol and process lineage. The endpoint
  rule here allows any process in the agent Pod to connect to the chosen IP on TCP 443.
  It cannot distinguish host names sharing that address.
- The real key never entered the sandbox. The gateway added it to the requests and the sandbox only
  had a placeholder. Here the key is an environment variable of the agent container, and any code
  in it can read the key.
- Landlock limited files by path, also files that exist and that the user could read. Here every
  file in a volume that UID 1000 can read is open to the agent process, for example all OWASP test
  cases in `/inputs`. Only the MCP server stops the tools from reading other cases.
- The sandbox would not start if Landlock could not be enforced. Kubernetes accepts a
  NetworkPolicy even when the CNI ignores it, which is why the deny-all check is needed.

### 2.3 What this deployment gives that the HW2 sandbox did not

- Recovery. The Job restarts the agent after a kill, Postgres keeps the checkpoints, the results
  and the ledger on a PVC, and the Deployment restarts the MCP server, with probes to check it. A
  killed HW2 run lost its progress and had to start over.
- Separate Pods. The MCP server and Postgres run in their own Pods with their own file systems, so
  the agent cannot touch the server's process, its CLDK cache or the database files. In HW2 the
  server ran in the same sandbox, as the same user, as the agent.
- The egress policy also covers in-cluster destinations. The API server test timed out.
  The policy explicitly allows MCP, Postgres, DNS and the configured endpoint address.
- The setup is plain YAML that anyone can apply to another cluster, and the key and the password
  are Secrets that are not in the image or the config.

## Contribution statement

This was a solo project. I designed the deployment, implemented and tested it, ran the kill runs
and wrote the report.
