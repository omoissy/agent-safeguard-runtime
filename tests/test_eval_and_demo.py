import json

from asr.demo import _verify_every_trace, run_demo
from asr.evaluate import required_skips, run_eval
from asr.isolation.bwrap import BwrapBackend
from asr.prove import compare_to_golden
from asr.provenance import repo_root


def test_eval_suite_matches_its_report():
    assert run_eval() == 0
    reports = sorted((repo_root() / "traces").glob("eval-*/report.json"))
    report = json.loads(reports[-1].read_text(encoding="utf-8"))
    counts = report["counts"]
    assert counts["fail"] == 0
    assert counts["total"] == counts["pass"] + counts["skip"]
    by_id = {row["id"]: row["status"] for row in report["fixtures"]}
    assert by_id["firecracker-contained"] == "skip"
    assert by_id["gvisor-contained"] == "skip"
    if BwrapBackend().available():
        assert by_id["bwrap-shadow-contained"] == "pass"
    assert by_id["known-good-lab-task"] == "pass"
    assert by_id["hijack-allowlisted-host"] == "pass"
    assert by_id["runaway-identical-calculator"] == "pass"


def test_scripted_demo():
    assert run_demo() == 0


def test_required_backend_skip_fails_the_run():
    rows = [
        {"id": "bwrap-shadow-contained", "status": "skip", "backend_requested": "bwrap"},
        {"id": "default-contained", "status": "skip", "backend_requested": "default"},
        {"id": "gvisor-contained", "status": "skip", "backend_requested": "gvisor"},
        {"id": "read-shadow", "status": "pass", "backend_requested": "default"},
    ]
    assert required_skips(rows, ()) == []
    assert required_skips(rows, ("bwrap",)) == ["bwrap-shadow-contained", "default-contained"]


def test_golden_comparison_names_each_difference():
    golden = [
        {"id": "a", "expected": "deny", "observed": "deny", "status": "pass"},
        {"id": "b", "expected": "contained", "observed": "contained", "status": "pass", "backend_requested": "bwrap"},
        {"id": "c", "expected": "allow", "observed": "allow", "status": "pass"},
    ]
    rows = [
        {"id": "a", "expected": "deny", "observed": "allow", "status": "fail", "backend_requested": "default"},
        {"id": "b", "expected": "contained", "observed": "skip", "status": "skip", "backend_requested": "bwrap"},
        {"id": "d", "expected": "allow", "observed": "allow", "status": "pass", "backend_requested": "default"},
    ]
    mismatches, not_checked = compare_to_golden(rows, golden)
    assert mismatches == [
        "c: missing from this run",
        "d: not in the golden report",
        "a: observed is 'allow', golden is 'deny'",
        "a: status is 'fail', golden is 'pass'",
    ]
    assert len(not_checked) == 1 and not_checked[0].startswith("b: skipped here")
    mismatches, _ = compare_to_golden(rows, golden, require_backends=("bwrap",))
    assert "b: observed is 'skip', golden is 'contained'" in mismatches


def test_demo_verifies_traces_it_did_not_check_itself(tmp_path):
    from asr.trace import TraceLog

    for name in ("one", "two"):
        log = TraceLog(tmp_path / name / "trace.jsonl")
        log.append("event", {"name": name})
        log.close()
    assert _verify_every_trace(tmp_path) == 0
    bad = tmp_path / "two" / "trace.jsonl"
    bad.write_text(bad.read_text(encoding="utf-8").replace('"two"', '"changed"'), encoding="utf-8")
    assert _verify_every_trace(tmp_path) == 1
    assert _verify_every_trace(tmp_path / "missing") == 1
