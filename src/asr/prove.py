"""One command that shows a change kept the runtime's behavior: asr prove.

It runs the scripted demo and the eval suite, checks every eval row against the
checked-in report in examples/eval, and verifies every trace both runs wrote.
"""

from __future__ import annotations

import json
import tempfile
from pathlib import Path
from typing import Any

from asr.demo import run_demo
from asr.evaluate import required_skips, run_eval
from asr.provenance import repo_root
from asr.trace import verify_trace

COMPARED = ("expected", "observed", "status")


def compare_to_golden(
    rows: list[dict[str, Any]], golden: list[dict[str, Any]], require_backends: tuple[str, ...] = ()
) -> tuple[list[str], list[str]]:
    """Return (mismatches, not_checked).

    A row that is a skip here but ran in the golden report is not checked rather than a
    mismatch, because the backend it needs is missing on this machine. With require_backends,
    such a skip of a required backend is a mismatch.
    """
    here = {str(row["id"]): row for row in rows}
    there = {str(row["id"]): row for row in golden}
    mismatches = [f"{name}: missing from this run" for name in sorted(there.keys() - here.keys())]
    mismatches += [f"{name}: not in the golden report" for name in sorted(here.keys() - there.keys())]
    required = set(required_skips(rows, require_backends))
    not_checked = []
    for name in sorted(here.keys() & there.keys()):
        row, gold = here[name], there[name]
        if row["status"] == "skip" and gold["status"] != "skip" and name not in required:
            not_checked.append(f"{name}: skipped here ({row.get('reason', 'backend missing')})")
            continue
        for field in COMPARED:
            if row.get(field) != gold.get(field):
                mismatches.append(f"{name}: {field} is {row.get(field)!r}, golden is {gold.get(field)!r}")
    return mismatches, not_checked


def verify_traces(directory: Path) -> list[str]:
    """Verify every .jsonl trace under a directory and return the ones that fail."""
    failures = []
    traces = sorted(directory.rglob("*.jsonl"))
    for path in traces:
        ok, detail = verify_trace(path)
        if not ok:
            failures.append(f"{path.relative_to(directory)}: {detail}")
    if not traces:
        failures.append(f"no traces under {directory}")
    return failures


def run_prove(require_backends: tuple[str, ...] = ()) -> int:
    root = repo_root()
    golden = json.loads((root / "examples" / "eval" / "report.json").read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory(prefix="asr-prove-") as scratch:
        out = Path(scratch)
        demo_code = run_demo(output=out / "demo")
        eval_code = run_eval(output=out / "eval", require_backends=require_backends)
        report = json.loads((out / "eval" / "report.json").read_text(encoding="utf-8"))
        mismatches, not_checked = compare_to_golden(report["fixtures"], golden["fixtures"], require_backends)
        bad_traces = verify_traces(out / "demo") + verify_traces(out / "eval")
        trace_count = len(list(out.rglob("*.jsonl")))
    checked = len(report["fixtures"]) - len(not_checked)
    print()
    print("prove")
    print(f"  demo: {'ok' if demo_code == 0 else 'failed'}")
    print(f"  eval: {'ok' if eval_code == 0 else 'failed'}")
    print(f"  eval rows matching examples/eval/report.json: {checked - len(mismatches)}/{checked}")
    for line in not_checked:
        print(f"    not checked: {line}")
    for line in mismatches:
        print(f"    mismatch: {line}")
    print(f"  traces verified: {trace_count - len(bad_traces)}/{trace_count}")
    for line in bad_traces:
        print(f"    failed: {line}")
    ok = demo_code == 0 and eval_code == 0 and not mismatches and not bad_traces
    print("prove ok" if ok else "prove failed")
    return 0 if ok else 1
