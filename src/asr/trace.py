"""Append-only hash-chained JSONL traces."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from asr.canonical import canonical, sha256_text

GENESIS = "0" * 64


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


class TraceLog:
    """Write-ahead log. Each line commits to the previous line's hash."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.prev_hash = GENESIS
        self.seq = 0
        self._handle = self.path.open("a", encoding="utf-8")

    def append(self, event_type: str, payload: dict[str, Any]) -> dict[str, Any]:
        self.seq += 1
        body = {
            "seq": self.seq,
            "ts": utc_now(),
            "type": event_type,
            "payload": payload,
            "prev_hash": self.prev_hash,
        }
        digest = sha256_text(canonical(body))
        record = dict(body)
        record["hash"] = digest
        line = canonical(record) + "\n"
        try:
            self._handle.write(line)
            self._handle.flush()
            self._fsync()
        except OSError:
            self.seq -= 1
            raise
        self.prev_hash = digest
        return record

    def _fsync(self) -> None:
        self._handle.flush()
        import os

        os.fsync(self._handle.fileno())

    def close(self) -> None:
        if not self._handle.closed:
            self._handle.flush()
            self._handle.close()


def verify_trace(path: Path) -> tuple[bool, str]:
    file_path = Path(path)
    if not file_path.is_file():
        return False, "trace file is missing"
    text = file_path.read_text(encoding="utf-8")
    if text.strip() == "":
        return False, "trace file is empty"
    if not text.endswith("\n"):
        return False, "trace file does not end with a newline"
    prev = GENESIS
    lines = text.splitlines()
    for index, line in enumerate(lines, start=1):
        if line.strip() == "":
            return False, f"line {index} is blank"
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            return False, f"line {index} is not json"
        if not isinstance(obj, dict) or "hash" not in obj:
            return False, f"line {index} has no hash"
        recorded = obj.pop("hash")
        if obj.get("prev_hash") != prev:
            return False, f"line {index} prev_hash does not continue the chain"
        if obj.get("seq") != index:
            return False, f"line {index} seq is {obj.get('seq')}"
        computed = sha256_text(canonical(obj))
        if computed != recorded:
            return False, f"line {index} hash does not match its contents"
        prev = recorded
    return True, f"ok {len(lines)} records"


def load_records(path: Path) -> list[dict[str, Any]]:
    records = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if line.strip():
            records.append(json.loads(line))
    return records


def replay(path: Path) -> str:
    rows = []
    for record in load_records(path):
        payload = record.get("payload") or {}
        summary = payload.get("reason") or payload.get("verdict") or payload.get("tool") or ""
        if isinstance(summary, dict):
            summary = canonical(summary)
        rows.append(f"{record['seq']:04d}  {record['type']:<20}  {summary}")
    return "\n".join(rows)
