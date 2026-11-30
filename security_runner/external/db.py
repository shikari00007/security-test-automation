"""osv-scanner offline vulnerability database: explicit, user-run download; offline use afterwards."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import shutil
import tempfile
from pathlib import Path

from .registry import TOOLS, db_dir

# Ecosystems covered by SEC-SC-020's lockfile globs and understood offline by osv-scanner.
ECOSYSTEMS = ("npm", "PyPI", "Go")
SEED_FILES = {   # minimal manifests that make osv-scanner fetch each ecosystem's database
    "package-lock.json": '{"name":"seed","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"seed","version":"1.0.0"},"node_modules/left-pad":{"version":"1.3.0"}}}\n',
    "requirements.txt": "jinja2==3.1.6\n",
    "go.mod": "module seed\n\ngo 1.21\n\nrequire github.com/gin-gonic/gin v1.9.1\n",
}
MAX_AGE_DAYS = 14


def cache_root() -> Path:
    return db_dir() / "osv-scalibr"


def meta_path() -> Path:
    return db_dir() / "db.json"


def _zip(eco: str) -> Path:
    return cache_root() / eco / "all.zip"


def _sha(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for c in iter(lambda: fh.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()


def status() -> tuple[bool, str]:
    mp = meta_path()
    if not mp.is_file():
        return False, "osv-scanner vulnerability database not downloaded (run: security-skills tools update-db osv-scanner)"
    try:
        meta = json.loads(mp.read_text())
        for eco, rec in meta["ecosystems"].items():
            z = _zip(eco)
            if not z.is_file() or z.stat().st_size != rec["bytes"]:
                return False, f"osv-scanner database for {eco} is missing or modified; re-run tools update-db osv-scanner"
    except (ValueError, KeyError, OSError):
        return False, "osv-scanner database record is corrupt; re-run tools update-db osv-scanner"
    return True, ""


def info() -> dict | None:
    """DB description used as execution evidence (hash of the recorded per-ecosystem hashes)."""
    try:
        meta = json.loads(meta_path().read_text())
    except (OSError, ValueError):
        return None
    ok, _ = status()
    if not ok:
        return None
    for eco, rec in meta["ecosystems"].items():   # full integrity check at use time
        if _sha(_zip(eco)) != rec["sha256"]:
            return None
    digest = hashlib.sha256(json.dumps(meta["ecosystems"], sort_keys=True).encode()).hexdigest()
    return {"downloaded_at": meta["downloaded_at"], "ecosystems": {e: r["sha256"] for e, r in meta["ecosystems"].items()},
            "sha256": digest}


def age_days(downloaded_at: str) -> float:
    t = dt.datetime.fromisoformat(downloaded_at)
    return (dt.datetime.now(dt.timezone.utc) - t).total_seconds() / 86400


def update(info_tool) -> dict:
    """NETWORK step (user-invoked): fetch the OSV databases with the pinned osv-scanner binary."""
    from .. import sandbox
    from .runtime import tool_env
    root = db_dir()
    root.mkdir(parents=True, exist_ok=True)
    stage = Path(tempfile.mkdtemp(prefix="ss-osvdb-"))
    home = tempfile.mkdtemp(prefix="ss-osvhome-")
    try:
        for name, text in SEED_FILES.items():
            (stage / name).write_text(text)
        env = tool_env("osv-scanner", home)
        env["XDG_CACHE_HOME"] = str(root)
        r = sandbox.safe_run([info_tool.path, "scan", "source", "--offline-vulnerabilities",
                              "--download-offline-databases", "--no-resolve", "--format", "json", "-r", str(stage)],
                             allowed={"osv-scanner"}, allowed_paths={info_tool.path}, timeout=900, mem_mb=24576,
                             fsize_mb=1024, extra_env=env, no_network=False, nproc=None)
    finally:
        shutil.rmtree(stage, ignore_errors=True)
        shutil.rmtree(home, ignore_errors=True)
    if r.timed_out or r.exit_code not in (0, 1):
        raise RuntimeError(f"osv-scanner database download failed (exit {r.exit_code}): {r.stderr[-300:]}")
    eco = {}
    for e in ECOSYSTEMS:
        z = _zip(e)
        if not z.is_file():
            raise RuntimeError(f"database for ecosystem {e} was not downloaded")
        eco[e] = {"sha256": _sha(z), "bytes": z.stat().st_size}
    meta = {"downloaded_at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"),
            "osv_scanner": TOOLS["osv-scanner"].version, "ecosystems": eco}
    meta_path().write_text(json.dumps(meta, indent=2) + "\n")
    return meta
