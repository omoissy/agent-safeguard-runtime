import pytest

from asr.broker import safe_calc
from asr.trace import verify_trace
from test_orchestrator import AllowClient, _session


@pytest.mark.parametrize(
    ("expression", "expected"),
    [("2**3", "8"), ("2**-1", "0.5"), ("(1+2)**2", "9"), ("-2**2", "-4"), ("2**8", "256")],
)
def test_power_within_the_cap(expression, expected):
    assert safe_calc(expression) == expected


@pytest.mark.parametrize("expression", ["2**9", "2**-9", "7**7**7", "10**100"])
def test_power_above_the_cap_is_rejected(expression):
    with pytest.raises(ValueError, match="exponent"):
        safe_calc(expression)


def test_session_denies_a_large_power_and_keeps_the_trace(tmp_path):
    session = _session(tmp_path, AllowClient(), ["policy"])
    try:
        allowed = session.submit("calculator", {"expression": "2**3"})
        denied = session.submit("calculator", {"expression": "7**7**7"})
    finally:
        trace = session.trace.path
        session.close()
    assert allowed.executed and allowed.output == "8"
    assert denied.verdict == "deny" and not denied.executed
    assert "exponent" in denied.reason
    ok, detail = verify_trace(trace)
    assert ok, detail
