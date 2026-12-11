from __future__ import annotations

import sys
from pathlib import Path

import pytest


SERVICE_ROOT = Path(__file__).resolve().parents[1]
if str(SERVICE_ROOT) not in sys.path:
    sys.path.insert(0, str(SERVICE_ROOT))


@pytest.fixture(autouse=True)
def configured_agent_token(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SURICATA_AGENT_TOKEN", "test-agent-token")
