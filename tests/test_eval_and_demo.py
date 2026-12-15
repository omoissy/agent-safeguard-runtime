import json

from asr.demo import run_demo
from asr.evaluate import required_skips, run_eval
from asr.isolation.bwrap import BwrapBackend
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
