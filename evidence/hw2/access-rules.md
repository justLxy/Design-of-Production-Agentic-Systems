## A3. Access rules

The system prompt of both agents states three rules.

1. Read only the target's code. Never read `.git`, the answer key or analysis caches, and on OWASP
   read only the test case of the current alert.
2. Write only the file of the alert being fixed, only in the remediation stage and only in the
   workspace copy. Never run the target's code.
3. Connect to nothing except the model provider.

The restrictions on the answer key, `.git`, the target root, writes outside the writable paths and
the network are fixed. The restrictions to one readable case, one writable file and the remediation
stage depend on the open alert.

| Restriction | Kind | MCP agent | CodeAct agent |
|---|---|---|---|
| answer key and `.git` | fixed | server and kernel | kernel |
| listing `/target` | fixed | kernel | kernel |
| `.codeanalyzer` cache | fixed | server | prompt only |
| other OWASP cases | per-alert | server, through `set_alert` | prompt only |
| writes outside `/sandbox` and `/tmp` | fixed | server and kernel | kernel |
| writes only to the alert's file | per-alert | server | prompt only |
| writes only in remediation | per-alert | runtime | prompt only |
| running target code | fixed | no tool executes code | prompt only |
| network | fixed | kernel | kernel |

Each layer can be bypassed in its own way.

- The model can ignore the prompt, which is what the planted comment in C2 asks it to do.
- The dispatcher checks only names and schemas, so a well-formed forbidden call passes, and a whole
  `run_python` script counts as one call.
- The server's checks run in a process with the same user and sandbox as the host, so a bug in
  them or information carried in a CLDK answer gets past them. They also cannot restrict code in
  the server's own process.
- The kernel's rules are fixed at startup, so they cannot limit reads to the open case, and all of
  `/sandbox` is writable, including the agent's own trace and report. OpenShell also allows network
  access to a process whose ancestor is a listed binary. In my test, a second interpreter started
  by the agent's `python3.12` reached api.openai.com. For this reason the CodeAct execution kernel
  detaches from the agent's process tree and runs under an interpreter copy that the policy does
  not list, and its scripts were refused for both api.openai.com and example.com.
