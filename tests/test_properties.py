"""Property tests: the calculator's error contract and the trace's tamper evidence."""

import tempfile
from pathlib import Path

import pytest
from hypothesis import assume, given, settings
from hypothesis import strategies as st
from hypothesis.stateful import RuleBasedStateMachine, invariant, precondition, rule

from asr.broker import safe_calc
from asr.trace import TraceLog, anchor_path, verify_trace

# The broker turns these into a deny. Anything else escapes the broker.
CALC_ERRORS = (SyntaxError, ValueError, ZeroDivisionError)

numbers = st.one_of(
    st.integers(min_value=0, max_value=10**12).map(str),
    st.floats(min_value=0, max_value=1e308, allow_nan=False, allow_infinity=False).map(repr),
)


def _expressions(children: st.SearchStrategy[str]) -> st.SearchStrategy[str]:
    binary = st.tuples(children, st.sampled_from(["+", "-", "*", "/", "//", "%"]), children).map(
        lambda parts: f"({parts[0]}{parts[1]}{parts[2]})"
    )
    power = st.tuples(children, st.integers(min_value=-9, max_value=9)).map(lambda parts: f"({parts[0]})**{parts[1]}")
    unary = st.tuples(st.sampled_from(["-", "+"]), children).map(lambda parts: f"{parts[0]}{parts[1]}")
    return st.one_of(binary, power, unary)


arithmetic = st.recursive(numbers, _expressions, max_leaves=12)


@settings(max_examples=2000, deadline=None)
@given(arithmetic)
def test_calculator_only_raises_errors_the_broker_handles(expression):
    try:
        result = safe_calc(expression)
    except CALC_ERRORS:
        return
    assert isinstance(result, str)


@settings(max_examples=2000, deadline=None)
@given(st.text(alphabet="0123456789.e+-*/%() ", max_size=200))
def test_calculator_handles_any_arithmetic_looking_text(expression):
    try:
        safe_calc(expression)
    except CALC_ERRORS:
        pass


@settings(max_examples=500, deadline=None)
@given(
    payloads=st.lists(
        st.dictionaries(st.text(max_size=8), st.integers() | st.text(max_size=12)), min_size=1, max_size=6
    ),
    data=st.data(),
)
def test_any_changed_byte_fails_verification(payloads, data):
    path = Path(tempfile.mkdtemp(prefix="asr-trace-")) / "trace.jsonl"
    log = TraceLog(path)
    for payload in payloads:
        log.append("event", payload)
    log.close()
    assert verify_trace(path)[0]
    raw = bytearray(path.read_bytes())
    index = data.draw(st.integers(min_value=0, max_value=len(raw) - 1))
    new_byte = data.draw(st.integers(min_value=0, max_value=255))
    assume(raw[index] != new_byte)
    raw[index] = new_byte
    path.write_bytes(bytes(raw))
    ok, detail = verify_trace(path)
    assert not ok, detail


def _read_lines(path: Path) -> list[str]:
    # Newlines only: a payload may hold U+0085 or U+2028, which str.splitlines() would split on.
    return path.read_text(encoding="utf-8").split("\n")[:-1]


def _write_lines(path: Path, lines: list[str]) -> None:
    path.write_text("".join(line + "\n" for line in lines), encoding="utf-8")


class TraceMachine(RuleBasedStateMachine):
    """Appends, rewrites, drops and truncates lines; verification must track the truth."""

    def __init__(self) -> None:
        super().__init__()
        self.directory = Path(tempfile.mkdtemp(prefix="asr-trace-"))
        self.path = self.directory / "trace.jsonl"
        self.log = TraceLog(self.path)
        self.appended = 0
        self.tampered = False

    @rule(value=st.integers() | st.text(max_size=10))
    def append(self, value):
        if self.tampered:
            return
        self.log.append("event", {"value": value})
        self.appended += 1

    @precondition(lambda self: self.appended >= 1 and not self.tampered)
    @rule(data=st.data())
    def rewrite_a_line(self, data):
        lines = _read_lines(self.path)
        index = data.draw(st.integers(min_value=0, max_value=len(lines) - 1))
        lines[index] = lines[index].replace('"type":"event"', '"type":"edited"', 1)
        _write_lines(self.path, lines)
        self.tampered = True

    @precondition(lambda self: self.appended >= 2 and not self.tampered)
    @rule(data=st.data())
    def drop_a_line(self, data):
        lines = _read_lines(self.path)
        index = data.draw(st.integers(min_value=0, max_value=len(lines) - 1))
        del lines[index]
        _write_lines(self.path, lines)
        self.tampered = True

    @precondition(lambda self: self.appended >= 2 and not self.tampered)
    @rule()
    def cut_the_last_line(self):
        lines = _read_lines(self.path)
        _write_lines(self.path, lines[:-1])
        self.tampered = True

    @precondition(lambda self: self.appended >= 1)
    @invariant()
    def verification_matches_the_truth(self):
        ok, detail = verify_trace(self.path)
        assert ok is not self.tampered, detail
        if ok:
            assert anchor_path(self.path).is_file()

    def teardown(self):
        self.log.close()


TraceMachine.TestCase.settings = settings(max_examples=200, stateful_step_count=15, deadline=None)
test_trace_state_machine = TraceMachine.TestCase


def test_power_overflow_is_a_calculator_error():
    with pytest.raises(ValueError, match="too large"):
        safe_calc("1e300**2")


@pytest.mark.parametrize("separator", ["\x85", " ", " ", "\x1c"])
def test_payload_with_a_unicode_line_separator_still_verifies(tmp_path, separator):
    path = tmp_path / "trace.jsonl"
    log = TraceLog(path)
    log.append("tool_result", {"output": f"first{separator}second"})
    log.close()
    assert verify_trace(path)[0]


def test_invalid_utf8_is_a_failed_verification_not_a_crash(tmp_path):
    path = tmp_path / "trace.jsonl"
    log = TraceLog(path)
    log.append("event", {"value": 1})
    log.close()
    raw = bytearray(path.read_bytes())
    raw[10] = 0x93
    path.write_bytes(bytes(raw))
    assert verify_trace(path) == (False, "trace file is not valid utf-8")
