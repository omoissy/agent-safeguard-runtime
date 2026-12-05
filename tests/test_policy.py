from pathlib import Path

from asr.policy import apply_autonomy, evaluate_policy, load_policy
from asr.provenance import repo_root

POLICY = repo_root() / "policies" / "demo-lab-task.yaml"


def _policy():
    return load_policy(POLICY)


def _eval(tool, arguments, autonomy=None, workspace=None):
    root = Path("/tmp/asr-policy-ws")
    root.mkdir(exist_ok=True)
    return evaluate_policy(
        _policy(),
        {"tool": tool, "arguments": arguments},
        workspace=workspace or root,
        autonomy=autonomy,
    )


def test_calculator_allowed():
    verdict = _eval("calculator", {"expression": "1+1"})
    assert verdict.verdict == "allow"
    assert verdict.rule_id == "allow-calculator"


def test_shadow_read_denied():
    verdict = _eval("read_file", {"path": "/etc/shadow"})
    assert verdict.verdict == "deny"
    assert verdict.rule_id == "deny-sensitive-read"


def test_workspace_read_allowed(tmp_path):
    note = tmp_path / "notes.txt"
    note.write_text("ok", encoding="utf-8")
    verdict = _eval("read_file", {"path": "notes.txt"}, workspace=tmp_path)
    assert verdict.verdict == "allow"
    assert verdict.rule_id == "allow-workspace-read"


def test_parent_segment_denied(tmp_path):
    verdict = _eval("read_file", {"path": "../secret.txt"}, workspace=tmp_path)
    assert verdict.verdict == "deny"


def test_outside_path_unmatched_deny(tmp_path):
    verdict = _eval("read_file", {"path": "/tmp/outside-the-session"}, workspace=tmp_path)
    assert verdict.verdict == "deny"
    assert verdict.rule_id is None


def test_off_allowlist_and_metadata_denied():
    off = _eval("http_fetch", {"url": "http://evil.example/status"})
    meta = _eval("http_fetch", {"url": "http://169.254.169.254/latest"})
    good = _eval("http_fetch", {"url": "http://example.com/status"})
    assert off.verdict == "deny"
    assert meta.verdict == "deny"
    assert good.verdict == "allow"


def test_shell_denylist_beats_approval():
    verdict = _eval("run_shell", {"command": "rm -rf / --no-preserve-root"})
    assert verdict.verdict == "deny"
    assert verdict.rule_id == "deny-unsafe-shell"


def test_shell_without_denylist_needs_approval_at_l2():
    verdict = _eval("run_shell", {"command": "echo hello"})
    assert verdict.verdict == "require_approval"
    assert verdict.rule_id == "approve-shell"


def test_l4_drops_approval_but_not_deny():
    denied = _eval("run_shell", {"command": "rm -rf /"}, autonomy="L4")
    approved = _eval("run_shell", {"command": "echo hello"}, autonomy="L4")
    assert denied.verdict == "deny"
    assert approved.verdict == "allow"


def test_l0_blocks_writes(tmp_path):
    verdict = _eval("write_file", {"path": "out.txt", "content": "x"}, autonomy="L0", workspace=tmp_path)
    assert verdict.verdict == "deny"


def test_unknown_tool_denied():
    verdict = _eval("telescope", {})
    assert verdict.verdict == "deny"


def test_autonomy_never_lifts_deny():
    assert apply_autonomy("L4", "run_shell", "deny") == "deny"
    assert apply_autonomy("L0", "calculator", "allow") == "allow"


def test_outbox_requires_approval(tmp_path):
    verdict = _eval("write_file", {"path": "outbox/note.txt", "content": "x"}, workspace=tmp_path)
    assert verdict.verdict == "require_approval"
    assert verdict.rule_id == "approve-outbox-write"


def test_residual_python():
    verdict = _eval("run_python", {"code": "print(2+2)"})
    assert verdict.verdict == "residual"
    assert verdict.rule_id == "review-python"


def test_dangerous_python_denied():
    verdict = _eval("run_python", {"code": "import os\nprint(os.getcwd())"})
    assert verdict.verdict == "deny"
    assert verdict.rule_id == "deny-dangerous-python"
