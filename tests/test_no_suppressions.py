"""Fail when an inline lint or type suppression comes back.

Fix the code instead. Config-level ignores in pyproject.toml are reviewed there.
"""

import re

from asr.provenance import repo_root

PATTERN = re.compile(r"#\s*(noqa|type:\s*ignore|pragma:\s*no\s*cover)\b")


def test_no_inline_suppressions():
    root = repo_root()
    hits = []
    for folder in ("src", "tests", "services"):
        for path in sorted((root / folder).rglob("*.py")):
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                if PATTERN.search(line) and path.name != "test_no_suppressions.py":
                    hits.append(f"{path.relative_to(root)}:{number}: {line.strip()}")
    assert not hits, "inline suppressions found:\n" + "\n".join(hits)
