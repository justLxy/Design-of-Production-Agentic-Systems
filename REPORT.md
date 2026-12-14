# Running the HW2 agent on Kubernetes (HW3)

I moved my HW2 agent to a KIND cluster and tested what happened when I stopped different parts of the system during a scan. I used Radicale for the recovery tests because it has just 10 alerts. That made it easy to follow one alert across restarts and check whether it showed up twice in the final report.

## Part 1. Deployment and recovery

The agent runs as a Kubernetes Job. It talks to the MCP server over streamable HTTP. The server runs as a Deployment, and Postgres runs as a StatefulSet with its own persistent volume.

I used the same model endpoint as in HW1 and HW2 for the five runs below. Each directory under `runs/` contains the config, report, trace and ledger. The Radicale runs also include the kill times and Pod logs.

| Run | What I tested | Result |
|---|---|---|
| `owasp-small` | 400,000-token limit | Bandit found 297 alerts. The agent classified 22 before it hit the budget. |
| `radicale-kills` | All four types of failure | 10 alerts classified |
| `radicale-kills-2` | Deleting the MCP Pod during a tool call | 10 alerts classified |
| `radicale-kills-3` | All four failures with different timing | 10 alerts classified |
| `sglang-1` | Full scan without interruptions | 21 alerts classified |

All five runs passed `scripts/check_run.py`. The OWASP report marks the remaining 275 alerts as `budget_exhausted`, so I can only estimate the cost of classifying all 297. Section 1.4 covers a separate test with a scripted model after I fixed several recovery bugs.

### 1.1 What happened during the kill tests

#### Killing the agent process

In `radicale-kills-3`, I tried to kill the agent between the second and third alerts. I had a script watch the trace and send `kill -9` as soon as the second alert's last remediation event appeared. That event is on line 80. On line 81, the agent resumed at **the second alert**.

The timing explains why. The agent writes the trace event first, then saves the result in Postgres, then saves the checkpoint. In this run, the process died before the result reached Postgres. The latest checkpoint still pointed to the second alert, so the agent started it again on line 83. If the result had already been saved, the agent would have skipped it even with the same checkpoint.

The agent runs as a child of `tini`, which is PID 1. When I killed the agent, `tini` exited with an error. With `restartPolicy: OnFailure`, Kubernetes restarted the container in the same Pod.

#### Deleting the agent Pod

Deleting the whole Pod also loses the conversation for the current alert. The Job creates a replacement Pod, and its init container waits for Postgres. The new Pod mounts the same `/work` volume but gets an empty `/tmp`.

For both kinds of agent restart, the last saved checkpoint determines where the graph starts. What gets repeated depends on when the agent stopped.

| When the agent stopped | What happens on restart |
|---|---|
| Between alerts | The agent skips any saved results and starts the first unfinished alert. No new model call is left open. |
| During a tool call | The agent restarts the current alert. `set_alert` restores its file from `/inputs`, so the agent can repeat the model calls, tools and edits for that alert. The tool itself leaves no open model call. |
| During a model call | The agent restarts the alert and gives the next call a new ID. The interrupted call stays open in the ledger because the agent never received its usage. |

I saw both kinds of interruption in `radicale-kills`. Killing the process left `call-00010` open. The agent resumed on trace line 52 and retried the second alert with `call-00011`. Later, I deleted the Pod during `locate`. Line 151 shows the tool request. The very next line is a `resume` for the same alert about 13 seconds later.

#### Deleting Postgres

My script labeled the third kill in `radicale-kills-3` as “between alerts.” When I compared `kills.log` with the ledger, I found that `call-00040` had started about 0.6 seconds before the delete. The agent recorded the reply on trace line 212 and stayed in the same attempt.

The replacement Postgres Pod used the same volume, `data-postgres-0`. The agent kept the reply in memory while it waited to save the usage. In `radicale-kills`, the agent log shows two failed connections before the agent recorded `call-00047` on trace line 246. Both calls have a matching finish record.

A tool call can continue while Postgres is down. The next database write waits and retries. Between alerts, a failed checkpoint write can make the agent reload the last checkpoint in the same process. If the result is already in Postgres, the graph skips that alert. Reloading a checkpoint this way doesn't start a new attempt.

#### Deleting the MCP server

It took more than one try to interrupt a tool call. In `radicale-kills-3`, the script targeted `search` on line 279. The result came back about 64 milliseconds later, and the kill log already counted 283 events. I couldn't tell from that run whether the delete affected `search`.

The clearest example was `radicale-kills-2`. I deleted the MCP Pod about 0.3 seconds after the `locate` request on line 8. The agent log (`logs/agent-final-agent-v87vr.log`) shows a lost connection and a retry. The result on line 9 came about 42 seconds after the request.

The new server read the workspace, scan scope and current alert from `/work/mcp-state.json`. It had to rebuild the CLDK analysis because the cache was in the old Pod's `/tmp`. The agent kept its conversation and retried just the tool call. It didn't reload a checkpoint or make another model call for the retry.

If the MCP Pod goes down between alerts or during a model call, the agent reconnects the next time it needs a tool. The model call can finish normally.

#### What survived

| Data | Agent process killed | Agent Pod deleted | Postgres Pod deleted | MCP Pod deleted |
|---|---|---|---|---|
| Checkpoints, results and ledger | Kept | Kept | Kept | Kept |
| Read-only source in `/inputs` | Kept | Kept | Kept | Kept |
| Trace, working files and MCP state in `/work` | Kept | Kept | Kept | Kept |
| Agent's `/tmp` | Kept | Lost | Kept | Kept |
| MCP server's CLDK cache | Kept | Kept | Kept | Lost |
| Current conversation | Lost | Lost | Kept | Kept |

### 1.2 Checkpoints and model calls

I used one LangGraph step per alert. Saving the entire conversation would let the agent resume halfway through an alert, but I only needed to keep the alert list, the cursor, the run status and any reason for stopping. The tradeoff is that a restart can repeat one alert's work.

At startup, the agent calls `PostgresSaver.setup()` and uses the run ID as the LangGraph thread ID. If it finds a checkpoint, it can reuse the Bandit scan. The `resume` event records the attempt, checkpoint ID and next unfinished alert. I chose `durability="sync"` so the next step waits for the previous checkpoint to finish.

Postgres uses `(run_id, alert_id)` as the primary key for results. This lets me run Radicale several times while keeping just one row per alert in each run. The agent builds `report.json` from those rows.

The ledger records `call_started` before the request and `call_finished` when the reply arrives. The agent then copies the call ID and usage into a `model_call` event. I checked that the input and output tokens from the finished calls added up to `budget.used_tokens`.

Two calls in the original runs had no finish record. One was `call-00010` in `radicale-kills`. The other was `call-00023` in `radicale-kills-3`, where I deleted the agent Pod during a model call. Trace line 129 starts attempt 3, and the next call was `call-00024`. Neither open call contributes to the local token total. The provider may still have billed both.

One bug I found was that the step counter could go backward after a restart. It used to come from the last checkpoint, which missed work on the unfinished alert. Now the agent adds up `call_started` rows and `tool_request` events across all attempts. Even an interrupted model call counts as a step. If a response includes extra tool calls after a successful `submit`, the agent keeps the classification and records refusals only while it has steps left.

### 1.3 Cases the kill tests can miss

- **Before the first checkpoint.** If the agent dies during the scan, it scans again. If Postgres fails on the first checkpoint write while the agent is still running, the agent can retry with the scan results in memory.
- **After saving usage.** A kill can leave a finished call in Postgres with no matching trace event. On restart, the agent writes the missing event with `repaired: true` before recording the new attempt. It also drops any incomplete last line from the trace.
- **After an edit but before the reply.** Retrying an edit used to risk applying it twice. The server now saves the request ID, a hash of the arguments and the file hashes before and after the proposed change. On retry it can finish a pending write, return the existing diff or refuse the request if the file changed unexpectedly. Opening a new alert clears this record.
- **Long outages or node loss.** The connection retries have a 15-minute limit, and the Job's `backoffLimit` is 20. I didn't test two failures at once or the loss of the KIND node. All the persistent volumes are on that one node.

### 1.4 Testing the fixes

I tested the updated image on a fresh KIND cluster using the staff config and kindnet. The loader Jobs fetched the pinned commits. Bandit returned the same alert IDs in the same order for all three targets.

For this test I used a small Python server in the cluster to simulate the model. It requested `locate` once and then submitted label 0 for every alert. That let me repeat the four failures on Radicale without spending more of the team budget. The files are in `runs/radicale-mock-recovery/`.

The MCP retry took about 48 seconds (trace lines 8–9). I deleted Postgres during the second model call, which finished in the same attempt (ledger lines 3–4). Killing the agent process after trace line 26 and deleting its Pod during `call-00004` led to two restarts. Both loaded the same checkpoint and returned to the second alert (lines 27 and 31).

The Job finished with 10 unique results and one terminal event on line 114. The ledger had 13 starts and 12 replies. The only open call was `call-00004`. The exported rows matched Postgres. The 25,200 tokens came from the script, so I left them out of the cost estimate.

## Part 2. Kubernetes and the HW2 OpenShell sandbox

### 2.1 File access

I got two different errors from `--test-get-file` in the test Pod. Reading `/etc/shadow` returned `denied: EACCES`. The file existed, but the agent ran as UID 1000 with all Linux capabilities dropped. Reading the OWASP answer key under either `/inputs` or `/work` returned `denied: ENOENT`. The loader removed it before copying the source to the input volume.

In HW2 the answer key was in the image. Landlock kept it out of reach by allowing specific folders under `/target` and leaving out the parent directory. The sandbox required Landlock to start. The policy from commit `e6bf152` is in `evidence/hw2/effective-policy.txt`, lines 10–31.

In Kubernetes, the agent has a read-only root filesystem and writes to `/work` and `/tmp`. It can still read other OWASP cases mounted under `/inputs`. The MCP server has to enforce the rule that tools can only read the current case.

### 2.2 Network access

In the original cluster, `--test-access-host` timed out after five seconds for both `example.com:443` and `kubernetes.default.svc:443`. The file and network denials all returned exit code 1. The commands and output are in `runs/test-commands/output.txt`.

The most useful check was trying both IP addresses for `api.openai.com`. I allowed `162.159.140.245:443`, which connected. The other address, `172.66.0.243:443`, timed out. Both had the same hostname, but kindnet enforced the single IP in the NetworkPolicy. The policy also allows MCP on port 8000, Postgres on 5432 and DNS on 53. I checked that `postgres:5432` worked.

The HW2 proxy could check the hostname, port, protocol and which process made the request. The policy lists `/usr/local/bin/python3.12` and `api.openai.com:443` (lines 32–52). In my HW2 test, a child interpreter inherited the agent's access. Once the CodeAct kernel ran separately under an unlisted interpreter, its requests to both hosts failed. I included the original test notes in `evidence/hw2/access-rules.md`.

The Kubernetes rule can't tell two hostnames apart if they share the allowed IP. It also applies to every process in the agent Pod. In HW2 the gateway added the real key to requests. Here the agent reads it from an environment variable backed by a Kubernetes Secret.

### 2.3 What changed for recovery

In HW2, losing the agent meant starting the run over. On Kubernetes, the Job can restart the agent while Postgres keeps its progress. The MCP server also has its own Pod and health checks. When I deleted that Pod during `locate`, the agent stayed up and kept its conversation. That was the clearest benefit of running the two processes separately.

## Contribution statement

I was the only student on this project. I was responsible for the agent, the Kubernetes setup, the recovery tests and the write-up.
