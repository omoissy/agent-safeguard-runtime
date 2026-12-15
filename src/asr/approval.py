"""Human approval gate. A missing or late decision is a deny."""

from __future__ import annotations

import time
from pathlib import Path

from asr.models import EvaluateResponse, to_verdict


def evaluate_approval(
    *,
    call_id: str,
    approval_dir: str | None,
    timeout_seconds: float,
) -> EvaluateResponse:
    if timeout_seconds <= 0:
        return EvaluateResponse(
            service="approval",
            verdict="deny",
            reason="approval timeout is 0; denied",
            deterministic=True,
            details={"timeout_seconds": timeout_seconds},
        )
    if not approval_dir:
        return EvaluateResponse(
            service="approval",
            verdict="deny",
            reason="approval directory is missing; denied",
            deterministic=True,
        )
    directory = Path(approval_dir)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / f"{call_id}.decision"
    path.write_text("", encoding="utf-8")
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        try:
            text = path.read_text(encoding="utf-8").strip().lower()
        except OSError:
            text = ""
        if text in {"allow", "deny"}:
            return EvaluateResponse(
                service="approval",
                verdict=to_verdict(text, allowed=("allow", "deny")),
                reason=f"operator wrote {text}",
                deterministic=True,
                details={"timeout_seconds": timeout_seconds},
            )
        time.sleep(0.02)
    return EvaluateResponse(
        service="approval",
        verdict="deny",
        reason="approval timed out; denied",
        deterministic=True,
        details={"timeout_seconds": timeout_seconds},
    )
