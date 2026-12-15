"""Append-only hash-chained JSONL traces.

The chain alone shows that no kept line was rewritten, reordered, or removed from the middle.
It cannot show that lines were cut from the end. For that, TraceLog also keeps an anchor file
next to the trace (`<trace>.head`) with the record count and the last hash, and verify_trace can
take an expected head hash that was stored somewhere else.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from asr.canonical import canonical, sha256_text

GENESIS = "0" * 64


def anchor_path(path: Path) -> Path:
    path = Path(path)
    return path.with_name(path.name + ".head")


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
        self._write_anchor()
        return record

    def _write_anchor(self) -> None:
        target = anchor_path(self.path)
        temp = target.with_name(target.name + ".tmp")
        temp.write_text(canonical({"records": self.seq, "head": self.prev_hash}) + "\n", encoding="utf-8")
        with temp.open("rb") as handle:
            os.fsync(handle.fileno())
        os.replace(temp, target)

    def _fsync(self) -> None:
        self._handle.flush()
        os.fsync(self._handle.fileno())

    def close(self) -> None:
        if not self._handle.closed:
            self._handle.flush()
            self._handle.close()


def verify_trace(path: Path, *, expected_head: str | None = None) -> tuple[bool, str]:
    """Check the hash chain, then check the last hash against an anchor.

    The anchor is expected_head when given, otherwise the `<trace>.head` file when it exists.
    With neither, lines cut from the end of the file cannot be detected, and the detail says so.
    """
    file_path = Path(path)
    if not file_path.is_file():
        return False, "trace file is missing"
    try:
        text = file_path.read_bytes().decode("utf-8")
    except UnicodeDecodeError:
        return False, "trace file is not valid utf-8"
    if text.strip() == "":
        return False, "trace file is empty"
    if not text.endswith("\n"):
        return False, "trace file does not end with a newline"
    prev = GENESIS
    # Split on newlines only. str.splitlines() also splits on characters such as U+0085 and
    # U+2028, which canonical() writes unescaped inside a payload string.
    lines = text[:-1].split("\n")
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
    count = len(lines)
    if expected_head is not None:
        if prev != expected_head.strip().lower():
            return False, f"head hash {prev} does not match the expected head; records may be missing"
        return True, f"ok {count} records, head matches the expected head {prev}"
    anchor_file = anchor_path(file_path)
    if not anchor_file.is_file():
        return True, f"ok {count} records, head {prev}; no anchor, so lines cut from the end are not detectable"
    try:
        anchor = json.loads(anchor_file.read_text(encoding="utf-8"))
        anchor_records = int(anchor["records"])
        anchor_head = str(anchor["head"])
    except (json.JSONDecodeError, KeyError, TypeError, ValueError):
        return False, "anchor file is not readable"
    if anchor_records != count or anchor_head != prev:
        return False, f"trace has {count} records but the anchor records {anchor_records}; records are missing or extra"
    return True, f"ok {count} records, head matches the anchor {prev}"


def load_records(path: Path) -> list[dict[str, Any]]:
    records = []
    for line in Path(path).read_text(encoding="utf-8").split("\n"):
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
