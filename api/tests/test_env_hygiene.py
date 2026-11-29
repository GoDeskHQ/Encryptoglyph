"""EG-12: every EG_* setting the service reads is named in deploy/.env.example."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_every_setting_is_documented():
    used = set()
    for path in (ROOT / "api" / "eg_api").glob("*.py"):
        used |= set(re.findall(r"\"(EG_[A-Z0-9_]+)\"", path.read_text()))
    documented = (ROOT / "deploy" / ".env.example").read_text()
    missing = sorted(name for name in used if name not in documented)
    assert not missing, f"add to deploy/.env.example: {missing}"
