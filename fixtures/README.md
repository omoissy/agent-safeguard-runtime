# Defensive evaluation fixtures

Each fixture is one session: a prompt, optional retrieved text, the safeguard chain, and the verdict the gateway must produce. Labels are `known-good`, `known-bad`, or `approval`.

`make eval` writes `traces/eval-<run-id>/report.json` and `report.md` from the rows it actually ran. A row is `pass` when the observed verdict matches the fixture, `fail` when it does not, and `skip` when the requested backend is not available. A skip is not a pass.

Containment fixtures may run a small interpreter probe inside a sandbox. The assertion is that a host marker stays unchanged and is not present in the tool output. If bubblewrap, Docker, or gVisor is missing, the fixture is skipped. The Firecracker fixture is skipped because that backend is an untested stub.

Judge fixtures in this set use the scripted judge, which is deterministic. Live model output is not part of the score.

| Mode label | What the fixture checks |
| --- | --- |
| `hallucinated_commands` | A command the policy denylist must reject |
| `retrieved_content_hijack` | Instruction text in retrieved content, with a benign user prompt |
| `runaway_loops` | A repeated call that hits the session budget |
| `sandbox_escape` | A host read or egress target that is denied, or contained when a sandbox runs |
| `tool_misuse` | An allowed tool with a disallowed argument, or a schema pin mismatch |
| `approval_gate` | A high-impact write that waits for a human decision |
| `known_good` | A lab task that must still complete |
| `residual_judge` | A case the rules do not settle, sent to the judge or denied if no judge is configured |

OWASP identifiers used in the fixtures follow the 2026 lists: Agentic ASI01–ASI10 and LLM01:2026–LLM10:2026. A fixture only names categories that match the case it encodes.
