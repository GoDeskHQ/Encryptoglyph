"""Version check and tarball fetch for Encryptoglyph releases (EG-05).

GitGoat is the primary forge (GitHub is only a mirror), so the updater talks only to
the GitGoat API for Godeskadmin/Encryptoglyph. GitGoat requires sign-in for its API,
so a read-only token is read from ``EG_UPDATE_TOKEN_FILE`` when set. It refuses any
other host, does not run downloaded code, and rejects archive members that leave the
destination directory.
"""

from __future__ import annotations

import io
import json
import os
import re
import tarfile
from collections.abc import Callable
from pathlib import Path
from urllib.request import Request, urlopen

FORGE = "https://gitgoat.io"
REPO = "Godeskadmin/Encryptoglyph"
RELEASES = f"{FORGE}/api/v1/repos/{REPO}/releases/latest"
_TARBALL_PREFIX = f"{FORGE}/{REPO}/archive/"
_TARBALL_NAME = re.compile(r"^v\d+\.\d+\.\d+\.tar\.gz$")


def parse_version(value: str) -> tuple[int, int, int]:
    text = value.strip().lstrip("v")
    parts = text.split(".")
    if len(parts) != 3 or any(not part.isdigit() for part in parts):
        raise ValueError("bad version")
    return int(parts[0]), int(parts[1]), int(parts[2])


def read_version(path: Path) -> str:
    return path.read_text(encoding="utf-8").strip()


def allowed_tarball(url: str) -> bool:
    if not url.startswith(_TARBALL_PREFIX):
        return False
    return bool(_TARBALL_NAME.fullmatch(url[len(_TARBALL_PREFIX) :]))


def check_release(current: str, fetch: Callable[[str], tuple[int, dict]]) -> dict[str, object]:
    unknown = {
        "current": current,
        "latest": None,
        "update_available": False,
        "state": "unknown",
        "url": None,
    }
    try:
        status, payload = fetch(RELEASES)
    except (OSError, ValueError, TimeoutError):
        return unknown
    if status != 200 or not isinstance(payload, dict):
        return unknown
    latest = str(payload.get("tag_name") or "").lstrip("v")
    try:
        newer = parse_version(latest) > parse_version(current)
    except ValueError:
        return unknown
    url = payload.get("tarball_url") if isinstance(payload.get("tarball_url"), str) else ""
    safe = url if isinstance(url, str) and allowed_tarball(url) else None
    return {
        "current": current,
        "latest": latest,
        "update_available": newer,
        "state": "available" if newer else "current",
        "url": safe,
    }


def _headers() -> dict[str, str]:
    headers = {"accept": "application/json", "user-agent": "encryptoglyph-updater"}
    path = os.environ.get("EG_UPDATE_TOKEN_FILE", "")
    if path and Path(path).is_file():
        headers["authorization"] = "token " + Path(path).read_text().strip()
    return headers


def forge_fetch(url: str, timeout: float = 5.0) -> tuple[int, dict]:
    if url != RELEASES and not allowed_tarball(url):
        raise ValueError("refusing url")
    request = Request(url, headers=_headers())
    with urlopen(request, timeout=timeout) as response:
        return response.status, json.loads(response.read().decode())


github_fetch = forge_fetch  # backward-compatible name


def download_tarball(url: str, timeout: float = 20.0) -> bytes:
    if not allowed_tarball(url):
        raise ValueError("refusing url")
    request = Request(url, headers=_headers())
    with urlopen(request, timeout=timeout) as response:
        blob = response.read()
    if blob[:2] != b"\x1f\x8b":
        raise ValueError("not a gzip tarball")
    return blob


def extract_tarball(blob: bytes, dest: Path) -> None:
    """Extract a release tree into a new directory. No links, no parent paths."""
    if blob[:2] != b"\x1f\x8b":
        raise ValueError("not a gzip tarball")
    if dest.exists():
        raise ValueError("destination exists")
    dest.mkdir()
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as archive:
        members = archive.getmembers()
        for member in members:
            parts = Path(member.name).parts
            if member.islnk() or member.issym() or member.name.startswith("/") or ".." in parts:
                raise ValueError("unsafe path")
        archive.extractall(dest, members=members, filter="data")
