"""Neutralise attacker-controlled text (file names, tool messages) before it enters a report.

Control characters (ESC, NUL, 0x01, C1, newlines, line/paragraph separators, bidi overrides, XML-illegal
noncharacters) are replaced by a visible escape so a hostile file name cannot inject Markdown structure,
terminal sequences or break XML well-formedness.
"""
from __future__ import annotations

import re

_CTL = re.compile("[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff\ufffe\uffff\ud800-\udfff]")


def _esc(m: "re.Match[str]") -> str:
    c = ord(m.group())
    return "\\x%02x" % c if c < 256 else "\\u%04x" % c


def strip_ctl(s: object) -> str:
    return _CTL.sub(_esc, str(s))


def md_text(s: object) -> str:
    """Safe inline Markdown text (also inside a code span): no control chars, no backticks, no raw HTML."""
    return strip_ctl(s).replace("`", "'").replace("<", "&lt;").replace(">", "&gt;")
