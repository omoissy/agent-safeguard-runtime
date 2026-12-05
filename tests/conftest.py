import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
os.environ.setdefault("PYTHONPATH", str(ROOT / "src"))


@pytest.fixture(scope="session")
def service_urls():
    from asr.services import spawn_services, stop_services

    urls, procs = spawn_services()
    yield urls
    stop_services(procs)
