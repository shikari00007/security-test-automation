"""Verifiable adapters for real external security tools (osv-scanner, gitleaks, semgrep).

Everything here is user-space, version/hash pinned and offline at run time. See
docs/EXTERNAL-TOOLS.md.
"""
from __future__ import annotations

from .registry import TOOLS, tools_dir  # noqa: F401
