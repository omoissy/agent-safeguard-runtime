from asr.provenance import repo_root
from asr.schemas import hash_tool, load_tool_schemas, pin_map, pin_mismatch


def test_pin_covers_full_definition_and_rejects_a_description_change():
    path = repo_root() / "policies" / "schemas" / "demo-tools.yaml"
    tools = load_tool_schemas(path)
    pins = pin_map(path)
    assert set(pins) == {tool["name"] for tool in tools}
    original = tools[0]
    changed = dict(original)
    changed["description"] = original["description"] + " changed"
    assert hash_tool(changed) != pins[original["name"]]
    assert pin_mismatch(pins, original["name"], None) is None
    assert "does not match" in pin_mismatch(pins, original["name"], changed)
    assert pin_mismatch(pins, "not-a-tool", None)


def test_to_verdict_fails_closed():
    from asr.models import VERDICTS, to_verdict

    assert VERDICTS == {"allow", "deny", "require_approval", "residual", "skip"}
    assert to_verdict("allow") == "allow"
    assert to_verdict("skip", allowed=("allow", "deny")) == "deny"
    assert to_verdict("ALLOW") == "deny"
    assert to_verdict(None) == "deny"
