"""Locate an installed tool, prove it is the pinned build, and run it in the sandbox."""
from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path

from .. import sandbox
from .install import sha256_file
from .registry import TOOLS, arch, tool_root, tools_dir

ENV_ENABLE = "SECURITY_SKILLS_EXTERNAL_TOOLS"
TOOL_MEM_MB = 24576   # RLIMIT_AS is virtual address space; Go/wazero reserves multi-GiB up front


class ToolUnavailable(RuntimeError):
    """Tool missing, tampered, or not the pinned version. Always means `blocked`, never `pass`."""


@dataclass(frozen=True)
class ToolInfo:
    name: str
    version: str            # exact version string reported by the binary
    path: str               # executable path used for execution
    binary_sha256: str      # sha256 of the pinned binary (semgrep: semgrep-core)
    arch: str
    entry_sha256: str = ""


_HASH_CACHE: dict = {}
_VERSION_CACHE: dict = {}


def _hash(p: Path) -> str:
    st = p.stat()
    k = (str(p), st.st_mtime_ns, st.st_size)
    if k not in _HASH_CACHE:
        _HASH_CACHE[k] = sha256_file(p)
    return _HASH_CACHE[k]


def _pin(name: str) -> dict | None:
    return TOOLS[name].assets.get(arch())


def locate(name: str, check_version: bool = True) -> ToolInfo:
    """Return the verified ToolInfo or raise ToolUnavailable(reason)."""
    if name not in TOOLS:
        raise ToolUnavailable(f"tool {name!r} is not registered")
    t = TOOLS[name]
    root = tool_root(name)
    meta_p = root / "install.json"
    if not meta_p.is_file():
        raise ToolUnavailable(f"{name} {t.version} is not installed (run: security-skills tools install {name})")
    try:
        meta = json.loads(meta_p.read_text())
    except ValueError:
        raise ToolUnavailable(f"{name}: install record is corrupt; reinstall")
    pin = _pin(name)
    if pin is None:
        raise ToolUnavailable(f"{name}: no pinned build for architecture {arch()}")
    if meta.get("version") != t.version or meta.get("asset_sha256") != pin["sha256"]:
        raise ToolUnavailable(f"{name}: installed build is not the pinned {t.version} release; reinstall")
    exe = root / meta["binary"]
    if not exe.is_file() or exe.is_symlink() and t.kind != "pip":
        raise ToolUnavailable(f"{name}: binary missing")
    core = root / meta["core_binary"] if meta.get("core_binary") else exe
    if not core.is_file():
        raise ToolUnavailable(f"{name}: binary missing")
    got = _hash(core)
    want = meta.get("core_sha256") or meta.get("binary_sha256")
    if got != want or (pin.get("binary_sha256") and got != pin["binary_sha256"]):
        raise ToolUnavailable(f"{name}: binary sha256 differs from the recorded/pinned value (tampered?); reinstall")
    entry = _hash(exe) if exe != core else ""
    if entry and entry != meta.get("binary_sha256"):
        raise ToolUnavailable(f"{name}: entrypoint sha256 differs from the install record (tampered?); reinstall")
    ver = _version(name, exe, got) if check_version else t.version
    return ToolInfo(name, ver, str(exe), got, arch(), entry)


def _version(name: str, exe: Path, digest: str) -> str:
    key = (str(exe), digest)
    if key in _VERSION_CACHE:
        return _VERSION_CACHE[key]
    t = TOOLS[name]
    home = tempfile.mkdtemp(prefix="ss-ver-")
    try:
        r = sandbox.safe_run([str(exe), *t.version_argv], allowed={name}, allowed_paths={str(exe)}, timeout=60,
                             mem_mb=TOOL_MEM_MB, extra_env=_tool_env(name, home), no_network=_can_isolate(), nproc=None)
    finally:
        shutil.rmtree(home, ignore_errors=True)
    m = re.search(t.version_regex, (r.stdout or "") + "\n" + (r.stderr or ""))
    if r.exit_code != 0 or not m:
        raise ToolUnavailable(f"{name}: could not determine version (exit {r.exit_code})")
    if m.group(1) != t.version:
        raise ToolUnavailable(f"{name}: binary reports version {m.group(1)}, pinned version is {t.version}")
    _VERSION_CACHE[key] = m.group(1)
    return m.group(1)


_ISOLATE: list = []


def _can_isolate() -> bool:
    if not _ISOLATE:
        import subprocess
        u = shutil.which("unshare")
        _ISOLATE.append(bool(u) and subprocess.run([u, "-rn", "true"], capture_output=True).returncode == 0)
    return _ISOLATE[0]


def can_isolate_network() -> bool:
    return _can_isolate()


def _tool_env(name: str, home: str) -> dict:
    env = {"HOME": home, "TMPDIR": home, "XDG_CACHE_HOME": home, "XDG_CONFIG_HOME": home, "XDG_DATA_HOME": home,
           "NO_COLOR": "1", "LANG": "C.UTF-8"}
    if name == "osv-scanner":
        from .registry import db_dir
        env["XDG_CACHE_HOME"] = str(db_dir())
    if name == "semgrep":
        env.update({"SEMGREP_SEND_METRICS": "off", "SEMGREP_ENABLE_VERSION_CHECK": "0",
                    "SEMGREP_SETTINGS_FILE": f"{home}/semgrep-settings.yml", "SEMGREP_VERSION_CACHE_PATH": f"{home}/vcache",
                    "PYTHONDONTWRITEBYTECODE": "1", "SEMGREP_LOG_FILE": f"{home}/semgrep.log"})
    return env


def tool_env(name: str, home: str) -> dict:
    return _tool_env(name, home)


def external_enabled(flag: str | None = None) -> bool:
    v = flag if flag is not None else os.environ.get(ENV_ENABLE, "off")
    return str(v).lower() in ("auto", "on", "1", "true", "yes")


def readiness(name: str) -> tuple[bool, str]:
    """Cheap readiness (no subprocess): installed, hash-verified, and (osv-scanner) DB present."""
    try:
        locate(name, check_version=False)
    except ToolUnavailable as e:
        return False, str(e)
    if TOOLS[name].needs_db:
        from . import db
        ok, why = db.status()
        if not ok:
            return False, why
    return True, ""


def all_status() -> dict:
    out = {}
    for n, t in TOOLS.items():
        ok, why = readiness(n)
        out[n] = {"pinned_version": t.version, "ready": ok, "reason": why}
    return out
