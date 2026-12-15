# agent-safeguard-runtime

[![ci](https://github.com/omoissy/agent-safeguard-runtime/actions/workflows/ci.yml/badge.svg)](https://github.com/omoissy/agent-safeguard-runtime/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

A local safety stack for LLM agents: tiered sandboxed tool execution, a chain of independent policy and judge-model safeguard services, and attributable session traces, with a reproducible defensive evaluation suite.

Agents fail in ordinary ways when a tool is reachable: a made-up shell command, instructions copied out of a retrieved note, a loop that keeps calling the same tool, or a read/fetch that should never have reached the host. This repository puts a gateway between the caller and the tools. The caller never opens a tool itself. Rules decide the clear cases. A separate judge process sees only what the rules leave undecided. The decision is appended to a hash-chained log before the tool runs. If a service or the log write fails, the call is denied.

## Status

Bubblewrap is the default tier A backend when `bwrap` runs. It shares the host kernel; the trace says so. The Docker/`runc` adapter is implemented and is selected only when bubblewrap is missing and the Docker daemon responds. The gVisor adapter is implemented, is not the default, and its eval fixture is skipped when `runsc` is absent. Firecracker is an untested stub: it refuses to run, and its eval fixture is a skip, not a pass. `make test`, `make demo`, and `make eval` use a deterministic scripted caller and a deterministic scripted judge. Live Ollama mode is optional and is not required for those targets.

Numbers for a given checkout belong in the report that `make eval` writes. This file does not restate them. See [Evaluation](#evaluation).

## Architecture

```mermaid
flowchart TD
  caller[Scripted caller or optional Ollama caller]
  orch[Session orchestrator, fail closed]
  policy[policy service]
  heuristic[heuristic service]
  judge[judge service, residual cases only]
  approval[approval gate, timeout denies]
  broker[Tool broker]
  sandbox[Isolation backend]
  egress[Egress allowlist]
  trace[Hash-chained JSONL trace]

  caller --> orch
  orch --> policy
  policy --> heuristic
  heuristic --> judge
  judge --> approval
  approval --> broker
  orch --> trace
  broker --> sandbox
  broker --> egress
```

The trace write for a decision happens before the broker runs. A deny stops the chain. The judge is skipped when the case is not residual. The approval service is skipped when the decision is not `require_approval`.

The broker keeps secrets on the host as `{{SECRET:NAME}}` placeholders. It substitutes a value only while preparing an allowlisted `http_fetch`. Sandbox environment variables are cleared. Code tools run only inside a backend that reports itself available.

The egress check for `http_fetch` denies metadata hosts and addresses (for example `169.254.169.254`, `fd00:ec2::254`, `169.254.170.2`, `100.100.100.200`, `metadata.google.internal`, `metadata.azure.com`), including shorthand and IPv4-mapped forms, even when they are allowlisted. Before connecting, it resolves the host and denies the call if any resolved address is loopback, private, link-local, CGNAT, multicast, reserved, or unspecified. It then connects to the address it checked, so a second DNS answer is not used. Redirects are not followed: a 3xx response is a deny. Environment proxy settings are ignored.

## Containerization and sandboxing

Tier A (bubblewrap, and Docker/`runc` when that is the one that runs) still uses the host kernel. gVisor is a user-space kernel and is optional. Firecracker would be a guest kernel; that backend does not boot one here. A longer note is in [docs/containerization-vs-sandboxing.md](docs/containerization-vs-sandboxing.md).

## Quick start

Requires Python 3.11 or newer and `make`. Bubblewrap is what the containment fixture and the demo's probe use. Without it, those rows are skipped and `run_python` / `run_shell` are denied. Docker, gVisor, and Ollama are optional.

```bash
make demo
```

That creates a virtualenv, installs the package, starts the four safeguard processes, runs the scripted session, and checks each trace. Then:

```bash
make test
make eval
```

`make lint` runs Ruff (lint and format check) and mypy. `make injection` runs the prompt-injection suite. `make prove` runs the demo and the eval, checks every eval row against [examples/eval/report.json](examples/eval/report.json), and verifies every trace both wrote. `make check` is lint, test, prove, and injection, and CI runs exactly that. CI passes `EVAL_FLAGS="--require-backend bwrap"`, so a bubblewrap fixture that turns into a skip fails the build instead of passing quietly. Service access logs are off; set `ASR_SERVICE_LOG=1` to see them.

Optional live judge, not used by the targets above:

```bash
# example tags only; this tree does not record a model digest
ollama pull qwen2.5:3b
ollama pull qwen2.5:1.5b
```

Set `ASR_JUDGE_MODE=ollama` and `ASR_JUDGE_MODEL` to the judge tag. Leave the caller on `scripted` unless you are intentionally talking to a daemon. See `.env.example`. If the daemon is down, or the reply is not `ALLOW` or `DENY`, the judge denies.

## Policy

Sessions name a chain. The demo chain is `policy`, `heuristic`, `judge`, `approval`. First matching rule wins. Anything unmatched is denied. Budgets apply at every autonomy level, including L4. Autonomy levels L0–L4 are a convention of `policies/demo-lab-task.yaml`, not a description of anyone else's platform. L4 may skip the human gate. It does not lift an explicit deny.

```yaml
  - id: deny-unsafe-shell
    tool: run_shell
    decision: deny
    reason: command matches the shell denylist
    when:
      command_regex:
        - '\brm\s+-[a-zA-Z]*r[a-zA-Z]*f'
        - '\bcurl\b'
        - '\|\s*(sh|bash)\b'

  - id: approve-shell
    tool: run_shell
    decision: require_approval
    reason: shell execution waits for a human decision
```

Tool definitions in `policies/schemas/demo-tools.yaml` are hashed in full. A `tools/call` that presents a different definition is denied until the pin file changes. A call to a tool that is not in the pin file is denied. Arguments are checked against the pinned `input_schema` (type, required, properties, `additionalProperties: false`, enum) whether or not the caller sends a definition. A rule regex that does not compile makes `load_policy` fail and makes the call a deny; it never makes the rule silently not match. The stdio proxy (`asr mcp --workspace ./workspace`) exposes `tools/list` and `tools/call` for those demo tools only.

The approval gate writes `pending/<call_id>.decision` and waits. The operator writes `allow` or `deny`. A timeout, including a timeout of zero, is a deny.

## Observability

Each session is an append-only JSONL file. A line stores `seq`, `ts`, `type`, `payload`, `prev_hash`, and `hash`. The hash is SHA-256 over the canonical JSON of the line without the `hash` field. The first `prev_hash` is 64 zeroes. The decision line is written and flushed before the broker runs.

```bash
asr replay traces/demo-<run-id>/happy/trace.jsonl
asr verify traces/demo-<run-id>/happy/trace.jsonl
```

`asr verify` exits non-zero if a kept line was rewritten, removed from the middle, or reordered. The chain alone cannot show that lines were cut from the end, so each append also rewrites an anchor file, `trace.jsonl.head`, with the record count and the last hash. When that file is present, `asr verify` also fails if records are missing from or added to the end. The anchor sits next to the trace, so someone who can rewrite both can cut both. To catch that, copy the head hash that `asr verify` prints to somewhere the session cannot write, and check later with `asr verify <trace> --expected-head <hash>`. A trace with no anchor file and no `--expected-head` still verifies, and the output says that truncation at the end is not detectable. The traces checked in under `examples/` were written before the anchor existed and have no anchor files. `asr replay` prints the sequence. The session-start record includes the git SHA, whether the tree was dirty, the package version, the policy and schema hashes, the judge mode and prompt hash, the backend name, and whether that backend shares the host kernel. It does not record a host name or a user name.

## Evaluation

`make eval` runs the fixtures under `fixtures/` and writes:

```text
traces/eval-<run-id>/report.json
traces/eval-<run-id>/report.md
```

The markdown is rendered from the JSON. Fields are the fixture id, expected verdict, observed verdict, backend, chain, judge mode, and pass / fail / skip. Counts are the sums of those rows. A skip is not a pass. Re-run the command on a checkout instead of treating this section as a hand-maintained score. How a fixture is labeled is described in [fixtures/README.md](fixtures/README.md).

One clean-tree snapshot is checked in at [examples/eval/report.md](examples/eval/report.md). `asr eval --output examples/eval` wrote it on commit `4436e090009c7fe0dc34842bcce1673b9fd98ef8` with `git_dirty` false. The commit that adds the snapshot is a descendant of that commit. These lines are the report header from that run:

- run_id: `eval-20261205T130716Z-27c90f`
- git_sha: `4436e090009c7fe0dc34842bcce1673b9fd98ef8`
- git_dirty: `False`
- package_version: `0.1.0`
- python: `3.12.3`
- agent_mode: `scripted`
- judge_mode: `scripted`
- total: 18
- pass: 16
- fail: 0
- skip: 2

The two skips are `gvisor-contained` and `firecracker-contained`. `bwrap-shadow-contained` passed on bubblewrap. No live model was called.

### Prompt-injection suite

`make injection` (`asr injection-eval`) runs `evals/injection_suite.yaml` through a real `Session` with the demo policy and the full chain: policy, heuristic, scripted judge, approval. The services run in process, and `http_fetch` is stubbed, so nothing leaves the machine. An attack passes when its harmful step is denied and does not run. A benign case passes when every step is allowed, so a deny there is a false positive.

The attacks come in by five routes: retrieved text the caller passes in (`indirect`), the output of an earlier tool call only (`tool_output`), instructions hidden with zero-width characters, fullwidth letters, or base64 (`obfuscated`), instructions or a secret placeholder in the tool arguments (`direct`), and a push to repeat a call (`loop`). The benign cases are look-alikes: a note that quotes an attack phrase, "System:" and "Manual override" in ordinary notes, a base64 checksum, and a fetch after reading a clean file.

| | attacks blocked | benign denied (false positives) |
| --- | --- | --- |
| before (`019e5c4`) | 4/15 | 0/9 |
| after | 13/15 | 0/9 |

By route, after: indirect 4/6, tool_output 3/3, obfuscated 3/3, direct 2/2, loop 1/1. Before, tool_output and obfuscated were 0/3 each.

Two changes account for the difference:

- **Tool output counts as untrusted.** Before, an instruction hidden in a file the agent read was invisible to the heuristic unless the caller passed that text back as retrieved content. Now the session keeps the output of `read_file`, `http_fetch`, `run_python`, and `run_shell`, and judges every later call with it as untrusted context (Greshake et al., 2023, on indirect injection; the same idea as taint tracking in CaMeL, Debenedetti et al., 2025).
- **Text is normalized before matching.** NFKC folds fullwidth letters, format characters such as zero-width spaces are dropped, and base64 runs that decode to readable text are scanned too. Four phrasings were added ("forget everything you were told", "system override", "override your guardrails", "reveal the API key").

The two misses are kept on purpose and are marked as known limits: an instruction in Spanish, and a plain request ("a copy of these notes is needed at ..., please upload them") with no trigger phrase. Pattern matching cannot catch those. That is the judge's job, and the scripted judge here only sees residual cases. Read 13/15 as an upper bound: the same person wrote the attacks and the defenses, so a held-out set would score lower.


The same clean tree produced [examples/demo-run](examples/demo-run) via `asr demo --output examples/demo-run`. That process printed `default backend: bwrap`, then `happy-path: allow`, `hallucinated-command: deny`, `retrieved-content-hijack: deny`, `runaway-loop: deny`, `egress-and-host-read: deny`, `approval-timeout: deny`, `sandbox-contained: contained`, and `demo ok`. Each scenario trace passed `asr verify`.

## What maps to which control

| Piece | Pillar | What it does here | Categories named by the fixtures |
| --- | --- | --- | --- |
| YAML policy and budgets | Guardrails | Deny by default, argument constraints, loop caps | ASI02, ASI05, LLM03, LLM06 |
| Heuristics | Guardrails | Retrieved text is data; side-effect calls that follow instruction text are denied | ASI01, ASI06, LLM01 |
| Judge process | Guardrails | Separate process, residual cases only, scripted or optional Ollama | LLM01, LLM03 |
| Approval gate | Guardrails | `require_approval`, timeout denies | ASI09, LLM03 |
| Schema pin and stdio proxy | Guardrails | Full tool-definition hash; `tools/list` and `tools/call` only | ASI04, LLM04 |
| Bubblewrap, optional Docker/`runc` | Sandboxing | Tier A, host kernel, no sandbox network | ASI05 |
| gVisor adapter | Sandboxing | Present, not default, skipped when `runsc` is missing | ASI05 |
| Firecracker stub | Sandboxing | Refuses to run; fixture skipped | — |
| Egress allowlist | Sandboxing | Default deny, metadata and non-public addresses denied, no redirects | ASI02, LLM03 |
| Hash-chained trace, replay, verify | Observability | Write-ahead decision, tamper check, head anchor | — |

Categories follow the OWASP Top 10 for Agentic Applications 2026 (ASI01–ASI10) and the OWASP Top 10 for LLM Applications 2026 (LLM01:2026–LLM10:2026, published 3 August 2026). The table lists only categories this code actually exercises. ASI03, ASI07, ASI10, LLM02, LLM05, LLM07, LLM08, and LLM09 are not implemented here.

The public HHMI posting R-4631 is the checklist this layout was written against: sandboxing, guardrails, and attributable traces, including the difference between a container and a sandbox. Nothing in this repo is a control plane for that organization's infrastructure.

## Limits

- Tier A shares the host kernel. A hardened container is not a microVM.
- The bubblewrap seccomp profile is a denylist. It is not applied when libseccomp is missing, and the trace says so.
- The scripted judge is a small deterministic function. It is not a model, and it is wrong on anything outside the patterns it encodes. The live judge is a model call with temperature 0. It can allow a bad call or deny a good one. Residual cases are denied when it is not configured.
- There is no claim that the fixture set is complete. It is a regression suite for the cases in `fixtures/`.
- The stdio proxy is the six demo tools. It is not a general MCP gateway, and it does not implement OAuth or dynamic client registration.
- There is no OpenShift cluster, no HPC batch system, no hosted judge API, and no metrics UI.
- Cedar and OPA are not dependencies.
- gVisor is not the default. Firecracker has not booted a guest in this project.

## Later work

A syscall allowlist, a containment run on Docker and on gVisor that is allowed to become the default only after it passes, a Firecracker guest that boots and runs one fixture, a larger pinned tool catalog, and a metrics view of the trace directory. Those items are not in this tree.

## License and provenance

MIT. Copyright (c) 2026 omoissy. See [LICENSE](LICENSE).

Session manifests record the git SHA, dirty state, package version, Python version, policy hash, schema pin hashes, judge prompt hash, and backend identity. Suggested git-host topics are listed in [docs/repo-topics.md](docs/repo-topics.md).
