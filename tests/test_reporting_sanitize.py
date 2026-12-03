"""Hostile file names / messages must not inject Markdown structure, terminal escapes or invalid XML."""
from __future__ import annotations

import re
from xml.dom import minidom

import pytest

from security_runner.reporting import junit, markdown

EVIL = "b`\n\n# INJECTED HEADING [click](https://evil.example)\n`.py"
CTL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def _run(path, reason="blocked: tool said \x1b[31mred\x07 `x`\n## H2", detail="d\x01"):
    finding = {"id": "FIND-1", "check_id": "SEC-SC-021", "domain": "supply-chain", "title": "Hard-coded secrets",
               "severity": "high", "confidence": "medium", "status": "candidate",
               "location": {"path": path, "line": 3},
               "evidence": [{"path": path, "line": 3, "snippet": "[secret redacted]\n# X `y`", "detail": detail}],
               "expected_secure_behavior": "none", "remediation": "fix"}
    ex = [{"check_id": "SEC-SC-021", "domain": "supply-chain", "status": "executed", "outcome": "fail",
           "reason": "", "duration_ms": 5, "assets": [], "observations": []},
          {"check_id": "SEC-SC-020", "domain": "supply-chain", "status": "blocked", "outcome": None,
           "reason": reason, "duration_ms": 0, "assets": [], "observations": []}]
    return {"run_id": "r1", "profile": "standard", "policy": {"mode": "static"},
            "target": {"path": path, "files_inspected": 1}, "domains": {"supply-chain": {"confidence": "high"}},
            "executions": ex, "findings": [finding]}


COV = {k: 0 for k in ("catalog_checks", "applicable", "executed", "passed", "failed", "inconclusive",
                      "blocked_or_untested", "not_applicable", "deferred_out_of_profile", "verified_vulnerabilities",
                      "reproduced_candidates", "unverified_candidates", "needs_validation", "rejected_candidates")}
COV["note"] = "n"


def test_markdown_hostile_file_name_cannot_inject_heading_or_link():
    out = markdown.render(_run(EVIL), COV)
    assert not any(ln.startswith("# INJECTED") or ln.startswith("## H2") for ln in out.splitlines())
    for ln in out.splitlines():
        assert not ln.lstrip().startswith(("# INJECTED", "## H2", "# X"))
    assert "\n\n# INJECTED" not in out


def test_markdown_has_no_control_characters():
    out = markdown.render(_run("a\x1b[31m\x1b]0;t\x07\x00\x01.py"), COV)
    assert not CTL.search(out)


def test_junit_hostile_names_are_well_formed_xml():
    for path in ("a\x01b.py", "a\x1b[31m.py", "a\x00.py", EVIL, "a\x85\x9b.py", "￾￿.py"):
        xml = junit.render(_run(path), COV)
        minidom.parseString(xml.encode("utf-8"))          # raises ExpatError on invalid XML
        assert not CTL.search(xml.replace("\n", ""))


def test_junit_keeps_normal_names_readable():
    xml = junit.render(_run("src/app.py"), COV)
    assert "src/app.py:3" in xml
