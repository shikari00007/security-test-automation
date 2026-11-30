"""Pinned tool registry: exact versions, official release URLs, expected SHA-256.

The hashes below were copied from the official published checksum files
(osv-scanner_SHA256SUMS, gitleaks_<v>_checksums.txt) and from PyPI for the semgrep wheel.
The installer ALSO downloads the published checksum file and requires it to agree with
these pins, so a tampered release asset or a tampered pin both fail closed.
"""
from __future__ import annotations

import os
import platform
from dataclasses import dataclass, field
from pathlib import Path

ENV_TOOLS_DIR = "SECURITY_SKILLS_TOOLS_DIR"
DEFAULT_DIRS = ("~/.local/share/security-skills/tools",)


@dataclass(frozen=True)
class Tool:
    name: str
    version: str
    kind: str                       # "binary" | "archive" | "pip"
    needs_db: bool = False
    # arch -> {asset, sha256}
    assets: dict = field(default_factory=dict)
    base_url: str = ""
    sums_asset: str = ""            # published checksum file (binary/archive kinds)
    member: str = ""                # file inside the archive
    version_regex: str = r"(\d+\.\d+\.\d+)"
    version_argv: tuple = ("--version",)


TOOLS: dict[str, Tool] = {
    "osv-scanner": Tool(
        name="osv-scanner", version="2.7.1", kind="binary", needs_db=True,
        base_url="https://github.com/google/osv-scanner/releases/download/v2.7.1/",
        sums_asset="osv-scanner_SHA256SUMS",
        assets={
            "x86_64": {"asset": "osv-scanner_linux_amd64",
                       "sha256": "fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8",
                       "binary_sha256": "fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8"},
            "aarch64": {"asset": "osv-scanner_linux_arm64",
                        "sha256": "983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81",
                        "binary_sha256": "983d22fbad9724514e3fcc6acc83b5fa64c5ffa6b0d9f510028f22c1b223ff81"},
        }),
    "gitleaks": Tool(
        name="gitleaks", version="8.30.1", kind="archive", version_argv=("version",),
        base_url="https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/",
        sums_asset="gitleaks_8.30.1_checksums.txt", member="gitleaks",
        assets={
            "x86_64": {"asset": "gitleaks_8.30.1_linux_x64.tar.gz",
                       "sha256": "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb",
                       "binary_sha256": "88f91962aa2f93ac6ab281d553b9e125f5197bbbce38f9f2437f7299c32e5509"},
            "aarch64": {"asset": "gitleaks_8.30.1_linux_arm64.tar.gz",
                        "sha256": "e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080",
                        "binary_sha256": "00e91bbe655bd7c47753e8cfe61cb76ea1a5d7e7702fe161ee40102b46b3823b"},
        }),
    "semgrep": Tool(
        name="semgrep", version="1.187.0", kind="pip",
        assets={
            "x86_64": {"asset": "semgrep-1.187.0-cp310.cp311.cp312.cp313.cp314.py310.py311.py312.py313.py314-none-manylinux_2_34_x86_64.whl",
                       "sha256": "ad160ed527bd153b96616814366a6d17f451d37babf75df6705327aede0cc8bd",
                       "binary_sha256": "81584fd307d8bc16dd4e57a53772d6e7f783ff525c5b06db145ba2b080af56ee"},
            "aarch64": {"asset": "semgrep-1.187.0-cp310.cp311.cp312.cp313.cp314.py310.py311.py312.py313.py314-none-manylinux_2_34_aarch64.whl",
                        "sha256": "79f0a3dc63607fada4ae2225599ab5eef8005124a8484814184df72805afcfc0",
                        "binary_sha256": "b6cac35799766d858565826a0bf55b99dbed68ad10258781a0dcbb8aeb263c24"},
        }),
}

# Hosts a release download may be served from (GitHub's CDN redirect targets).
ALLOWED_DOWNLOAD_HOSTS = ("github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com",
                          "github-releases.githubusercontent.com")


def arch() -> str:
    m = platform.machine().lower()
    return {"amd64": "x86_64", "arm64": "aarch64"}.get(m, m)


def tools_dir() -> Path:
    """Install root. Env override, else the first existing default, else the first default."""
    env = os.environ.get(ENV_TOOLS_DIR)
    if env:
        return Path(env).expanduser()
    for d in DEFAULT_DIRS:
        p = Path(d).expanduser()
        if (p / "security-skills-tools.marker").exists() or any((p / n).is_dir() for n in TOOLS):
            return p
    return Path(DEFAULT_DIRS[0]).expanduser()


def tool_root(name: str) -> Path:
    t = TOOLS[name]
    return tools_dir() / name / t.version


def db_dir() -> Path:
    return tools_dir() / "osv-scanner" / "db"
