"""Copy exactly the files an external tool may see into a private directory, hashing them.

Why: (1) the tool examines precisely the bytes we hash (no TOCTOU), (2) symlinks and files outside
the discovered set are never visible, (3) target-controlled tool configuration/ignore files
(.gitleaks.toml, .gitleaksignore, osv-scanner.toml, .semgrepignore, .gitignore) are not copied, so a
scanned repository cannot suppress its own findings.
"""
from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path, PurePosixPath

EXT_MAX_FILE = 8 * 1024 * 1024
EXT_MAX_TOTAL = 96 * 1024 * 1024
CONFIG_NAMES = {".gitleaks.toml", ".gitleaksignore", "osv-scanner.toml", ".semgrepignore", ".gitignore",
                ".semgrep.yml", ".semgrep.yaml", ".pre-commit-config.yaml"}


def stage(root: Path, rels: list[str], dest: Path) -> tuple[list[dict], list[dict], list[str]]:
    """-> (assets, skipped, ignored_config_files)."""
    assets, skipped, ignored, total = [], [], 0, 0
    ignored = []
    root_real = root.resolve()
    for rel in sorted(rels):
        pp = PurePosixPath(rel)
        if pp.is_absolute() or ".." in pp.parts:
            skipped.append({"path": rel, "reason": "unsafe path"})
            continue
        if pp.name in CONFIG_NAMES:
            ignored.append(rel)
            continue
        src = root / rel
        # O_NOFOLLOW only protects the last component: a symlinked intermediate directory could still
        # point outside the target, so the resolved parent must stay inside the resolved root.
        try:
            parent = src.parent.resolve(strict=True)
        except (OSError, RuntimeError):
            skipped.append({"path": rel, "reason": "unreadable or symlink"})
            continue
        if parent != root_real and root_real not in parent.parents:
            skipped.append({"path": rel, "reason": "resolves outside target"})
            continue
        try:
            fd = os.open(src, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError:
            skipped.append({"path": rel, "reason": "unreadable or symlink"})
            continue
        with os.fdopen(fd, "rb") as fh:
            st = os.fstat(fh.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_size > EXT_MAX_FILE:
                skipped.append({"path": rel, "reason": f"larger than {EXT_MAX_FILE >> 20} MiB or not a regular file"})
                continue
            if total + st.st_size > EXT_MAX_TOTAL:
                skipped.append({"path": rel, "reason": "total size cap reached"})
                continue
            data = fh.read(EXT_MAX_FILE + 1)
        if len(data) > EXT_MAX_FILE:
            skipped.append({"path": rel, "reason": "file grew while reading"})
            continue
        total += len(data)
        out = dest / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_bytes(data)
        assets.append({"path": rel, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)})
    return assets, skipped, ignored
