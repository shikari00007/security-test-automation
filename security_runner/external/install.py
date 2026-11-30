"""User-space installer. Never uses sudo, never runs an installer script, refuses on any
checksum mismatch. Release binaries come from the official GitHub release of the pinned
version; semgrep comes from PyPI into its own venv (wheel SHA-256 pinned in registry.py).
"""
from __future__ import annotations

import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import re
import tarfile
import tempfile
from pathlib import Path
from typing import Callable

from ..paths import DATA_DIR
from .registry import ALLOWED_DOWNLOAD_HOSTS, TOOLS, Tool, arch, tool_root, tools_dir

MAX_DOWNLOAD = 150 * 1024 * 1024
ENV_PIP_PROXY = "SECURITY_SKILLS_PIP_PROXY"
ENV_CA_BUNDLE = "SECURITY_SKILLS_CA_BUNDLE"      # opt-in: extra/corporate CA bundle file for pip downloads
PYPI_INDEX = "https://pypi.org/simple"


class InstallError(RuntimeError):
    pass


class ChecksumMismatch(InstallError):
    pass


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _host_scheme(url: str) -> tuple[str, str]:
    m = re.match(r"^([a-z][a-z0-9+.-]*)://([^/:?#@]+)(?::\d+)?(?:[/?#]|$)", url, re.I)
    return (m.group(1).lower(), m.group(2).lower()) if m else ("", "")


def _check_url(url: str) -> None:
    scheme, host = _host_scheme(url)
    if scheme != "https" or host not in ALLOWED_DOWNLOAD_HOSTS:
        raise InstallError(f"refusing to download from {scheme}://{host}: not an allowed https release host")


def default_fetch(url: str, max_bytes: int = MAX_DOWNLOAD) -> bytes:
    """HTTPS GET through curl (argv, no shell). Redirects are followed manually so every hop is
    checked against the release-host allow-list; the runner package itself imports no network modules."""
    curl = shutil.which("curl")
    if not curl:
        raise InstallError("curl is required for downloads (or place the verified files manually)")
    with tempfile.TemporaryDirectory(prefix="ss-dl-") as td:
        for _ in range(5):
            _check_url(url)
            hdr, body = Path(td) / "h", Path(td) / "b"
            r = subprocess.run([curl, "-sS", "--proto", "=https", "--tlsv1.2", "--max-time", "600",
                                "--max-filesize", str(max_bytes), "-A", "security-skills-installer",
                                "-D", str(hdr), "-o", str(body), "--", url],
                               capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=660)
            if r.returncode != 0:
                raise InstallError(f"download failed ({r.returncode}): {r.stderr.strip()[-200:]}")
            head = hdr.read_text("latin-1").split("\r\n\r\n")
            last = [h for h in head if h.startswith("HTTP/")][-1]
            code = int(last.split()[1])
            if 300 <= code < 400:
                loc = re.search(r"(?im)^location:\s*(\S+)", last)
                if not loc:
                    raise InstallError("redirect without Location")
                url = loc.group(1)
                continue
            if code != 200:
                raise InstallError(f"download failed: HTTP {code}")
            data = body.read_bytes()
            if len(data) > max_bytes:
                raise InstallError("download exceeds the size cap")
            return data
    raise InstallError("too many redirects")


def parse_checksums(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2 and len(parts[0]) == 64:
            out[parts[1].lstrip("*")] = parts[0].lower()
    return out


def _asset(t: Tool) -> dict:
    a = t.assets.get(arch())
    if not a:
        raise InstallError(f"{t.name}: no pinned release for architecture {arch()!r} (supported: {sorted(t.assets)})")
    return a


def install(name: str, *, fetch: Callable[[str], bytes] | None = None,
            pip_download: Callable[..., None] | None = None) -> dict:
    """Install pinned ``name``. Returns the install record. Raises InstallError (never installs on mismatch)."""
    if name not in TOOLS:
        raise InstallError(f"unknown tool {name!r}; known: {sorted(TOOLS)}")
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        raise InstallError("refusing to install as root; tools are installed in user space only")
    t = TOOLS[name]
    fetch = fetch or default_fetch
    root = tool_root(name)
    if root.exists():
        shutil.rmtree(root)
    root.parent.mkdir(parents=True, exist_ok=True)
    # venv scripts embed absolute paths, so the pip kind is built in place (removed again on failure)
    in_place = t.kind == "pip"
    if in_place:
        root.mkdir()
        tmp = root
    else:
        tmp = Path(tempfile.mkdtemp(prefix=f".install-{name}-", dir=root.parent))
    try:
        rec = _install_pip(t, tmp, pip_download) if t.kind == "pip" else _install_release(t, tmp, fetch)
        rec.update({"name": name, "version": t.version, "arch": arch()})
        (tmp / "install.json").write_text(json.dumps(rec, indent=2) + "\n")
        if not in_place:
            os.replace(tmp, root)
        return rec
    except BaseException:
        shutil.rmtree(tmp, ignore_errors=True)
        raise


def _install_release(t: Tool, tmp: Path, fetch) -> dict:
    a = _asset(t)
    sums = parse_checksums(fetch(t.base_url + t.sums_asset).decode("utf-8", "replace"))
    published = sums.get(a["asset"])
    if not published:
        raise ChecksumMismatch(f"{a['asset']} is not listed in the published checksum file {t.sums_asset}")
    if published != a["sha256"]:
        raise ChecksumMismatch(f"published checksum for {a['asset']} ({published}) differs from the value pinned in "
                               f"this release ({a['sha256']}); refusing to install")
    blob = fetch(t.base_url + a["asset"])
    got = hashlib.sha256(blob).hexdigest()
    if got != a["sha256"]:
        raise ChecksumMismatch(f"sha256 mismatch for {a['asset']}: expected {a['sha256']}, got {got}; refusing to install")
    (tmp / "bin").mkdir()
    dest = tmp / "bin" / t.name
    if t.kind == "archive":
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as tf:
            m = next((m for m in tf.getmembers() if m.name in (t.member, "./" + t.member)), None)
            if m is None or not m.isfile():
                raise InstallError(f"archive does not contain regular file {t.member!r}")
            data = tf.extractfile(m).read()   # read bytes only; nothing is extracted by name
        dest.write_bytes(data)
    else:
        dest.write_bytes(blob)
    dest.chmod(0o755)
    return {"binary": "bin/" + t.name, "binary_sha256": sha256_file(dest), "asset": a["asset"],
            "asset_sha256": got, "source": t.base_url + a["asset"]}


def pip_env() -> dict:
    """Environment for every pip invocation: nothing is inherited from the caller except PATH. No PIP_*
    (index/extra-index/config), PYTHONPATH/PYTHONSTARTUP, SSL_CERT_* or proxy variables; a proxy is used only
    if explicitly configured through SECURITY_SKILLS_PIP_PROXY and a CA bundle only through SECURITY_SKILLS_CA_BUNDLE (a file path). HOME points at a nonexistent directory (no user config or cache)."""
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": "/nonexistent-security-skills-pip-home",
           "PIP_CONFIG_FILE": os.devnull, "PIP_NO_INPUT": "1", "PIP_DISABLE_PIP_VERSION_CHECK": "1",
           "PIP_NO_CACHE_DIR": "1", "LANG": "C.UTF-8", "PYTHONNOUSERSITE": "1"}
    proxy = os.environ.get(ENV_PIP_PROXY)
    if proxy:
        env["HTTPS_PROXY"] = env["HTTP_PROXY"] = proxy
    ca = os.environ.get(ENV_CA_BUNDLE)
    if ca:
        cp = Path(ca)
        if not cp.is_absolute() or not cp.is_file():
            raise InstallError(f"{ENV_CA_BUNDLE} must be the absolute path of an existing CA bundle file (got {ca!r})")
        env["PIP_CERT"] = env["SSL_CERT_FILE"] = env["REQUESTS_CA_BUNDLE"] = str(cp.resolve())
    return env


def _run(cmd: list[str], env: dict | None = None) -> None:
    r = subprocess.run(cmd, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=1800, env=env)
    if r.returncode != 0:
        raise InstallError(f"{cmd[:3]} failed: {(r.stderr or r.stdout)[-400:]}")


def lock_path(t: Tool, a: str | None = None) -> Path:
    return DATA_DIR / "semgrep" / f"{t.name}-{t.version}-{a or arch()}-requirements.txt"


def default_pip_download(lock: Path, dest: Path, py: str) -> None:
    """Download exactly the hash-locked wheels (semgrep and every transitive dependency); pip refuses anything else."""
    _run([py, "-m", "pip", "download", "--no-input", "--disable-pip-version-check", "--only-binary=:all:", "--no-deps",
          "--require-hashes", "--index-url", PYPI_INDEX, "-r", str(lock), "-d", str(dest)], env=pip_env())


def _install_pip(t: Tool, tmp: Path, pip_download) -> dict:
    a = _asset(t)
    lock = lock_path(t)
    if not lock.is_file():
        raise InstallError(f"{t.name}: no pinned release for architecture {arch()!r}: hash-locked requirements file "
                           f"{lock.name} is not shipped (unsupported platform)")
    if a["sha256"] not in lock.read_text():
        raise InstallError(f"{lock.name} does not contain the pinned {a['asset']} hash; refusing to install")
    venv = tmp / "venv"
    _run([sys.executable, "-m", "venv", str(venv)], env=pip_env())
    py = str(venv / "bin" / "python")
    wheels = tmp / "wheels"
    wheels.mkdir()
    (pip_download or default_pip_download)(lock, wheels, py)
    whl = wheels / a["asset"]
    if not whl.is_file():
        raise InstallError(f"expected wheel {a['asset']} was not downloaded")
    got = sha256_file(whl)
    if got != a["sha256"]:
        raise ChecksumMismatch(f"sha256 mismatch for {a['asset']}: expected {a['sha256']}, got {got}; refusing to install")
    # install only what was just downloaded, every wheel hash-verified, no dependency resolution, no network
    _run([py, "-m", "pip", "install", "--no-input", "--disable-pip-version-check", "--no-index", "--no-deps",
          "--require-hashes", "--find-links", str(wheels), "-r", str(lock)], env=pip_env())
    shutil.rmtree(wheels, ignore_errors=True)
    entry = venv / "bin" / "semgrep"
    core = next(iter((venv / "lib").glob("python*/site-packages/semgrep/bin/semgrep-core")), None)
    if not entry.is_file() or core is None:
        raise InstallError("semgrep entrypoint/semgrep-core not found after install")
    return {"binary": str(entry.relative_to(tmp)), "binary_sha256": sha256_file(entry),
            "core_binary": str(core.relative_to(tmp)), "core_sha256": sha256_file(core),
            "asset": a["asset"], "asset_sha256": got, "source": "pypi"}
