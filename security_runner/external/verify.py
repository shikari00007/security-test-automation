"""Structural + semantic verification of executed external-check records.

A forged or hand-edited run must not be able to claim "gitleaks ran and found nothing". These rules
reject executed external checks that lack the execution evidence, name an unregistered tool, report
an impossible exit code / flag set, or contradict the pinned build.
"""
from __future__ import annotations

import hashlib
import re

from .registry import TOOLS

HEX64 = re.compile(r"^[0-9a-f]{64}$")

# tool -> (allowed exit codes, exit code meaning "findings", required argv tokens, forbidden argv tokens)
RULES = {
    "osv-scanner": ({0, 1}, 1, ["--offline", "--offline-vulnerabilities"], ["--download-offline-databases", "--serve"]),
    "gitleaks": ({0, 77}, 77, ["--redact"], ["--verbose", "-v"]),
    "semgrep": ({0}, None, ["--metrics=off", "--disable-version-check", "--config"], []),
}
REQUIRED = ["tool", "version", "binary_sha256", "argv", "exit_code", "elapsed_s", "output_sha256", "network_isolated"]


def validate_external(rec: dict, check: dict, tag: str) -> list[str]:
    errs: list[str] = []
    ext = rec.get("external")
    tool = check.get("rule")
    if tool not in TOOLS:
        return [f"{tag}: external check names tool {tool!r} which is not registered"]
    if not isinstance(ext, dict):
        return [f"{tag}: executed external check lacks execution evidence (tool/version/binary hash/argv/exit code/output hash)"]
    for k in REQUIRED:
        if k not in ext or ext[k] in (None, ""):
            errs.append(f"{tag}: external evidence missing '{k}'")
    if errs:
        return errs
    t = TOOLS[tool]
    if ext["tool"] != tool:
        errs.append(f"{tag}: evidence tool {ext['tool']!r} does not match the check's tool {tool!r}")
    if ext["version"] != t.version:
        errs.append(f"{tag}: tool version {ext['version']!r} is not the pinned version {t.version}")
    for k in ("binary_sha256", "output_sha256"):
        if not (isinstance(ext[k], str) and HEX64.match(ext[k])):
            errs.append(f"{tag}: external evidence '{k}' is not a sha256")
    pin = t.assets.get(ext.get("arch") or "", {})
    if pin.get("binary_sha256") and ext.get("binary_sha256") != pin["binary_sha256"]:
        errs.append(f"{tag}: binary sha256 does not match the pinned {tool} {t.version} build")
    if not pin and ext.get("arch") not in t.assets:
        errs.append(f"{tag}: unsupported architecture {ext.get('arch')!r}")
    codes, find_code, required, forbidden = RULES[tool]
    ec = ext["exit_code"]
    if not isinstance(ec, int) or isinstance(ec, bool) or ec not in codes:
        errs.append(f"{tag}: exit code {ec!r} is not a completed-run exit code for {tool} (expected one of {sorted(codes)})")
    if ext.get("timed_out"):
        errs.append(f"{tag}: timed-out tool run cannot be an executed check")
    if not isinstance(ext["elapsed_s"], (int, float)) or isinstance(ext["elapsed_s"], bool) or ext["elapsed_s"] < 0:
        errs.append(f"{tag}: invalid elapsed time")
    argv = ext["argv"]
    if not (isinstance(argv, list) and argv and all(isinstance(a, str) for a in argv) and argv[0] == tool):
        errs.append(f"{tag}: argv must be a list starting with the tool name")
    else:
        for r in required:
            if not any(a == r or a.startswith(r + "=") for a in argv):
                errs.append(f"{tag}: argv lacks required safety flag {r}")
        for f in forbidden:
            if f in argv:
                errs.append(f"{tag}: argv contains forbidden flag {f}")
        if tool == "semgrep":
            i = argv.index("--config") if "--config" in argv else -1
            if i < 0 or i + 1 >= len(argv) or argv[i + 1] != "<rules>":
                errs.append(f"{tag}: semgrep must run with the bundled local ruleset only")
            if argv.count("--config") != 1:
                errs.append(f"{tag}: semgrep must use exactly one --config")
    if ext.get("network_isolated") is not True and not ext.get("isolation_waived"):
        # recorded honestly by the runner when unshare is unavailable AND the user waived isolation
        errs.append(f"{tag}: tool was not run under network isolation")
    if tool == "semgrep":
        from .adapters import RULESET
        want = hashlib.sha256(RULESET.read_bytes()).hexdigest() if RULESET.is_file() else None
        if not (isinstance(ext.get("ruleset_sha256"), str) and HEX64.match(ext["ruleset_sha256"])):
            errs.append(f"{tag}: semgrep evidence lacks ruleset_sha256")
        elif want and ext["ruleset_sha256"] != want:
            errs.append(f"{tag}: ruleset_sha256 differs from the bundled ruleset")
    if tool == "osv-scanner":
        d = ext.get("db")
        if not (isinstance(d, dict) and isinstance(d.get("sha256"), str) and HEX64.match(d["sha256"]) and d.get("downloaded_at")):
            errs.append(f"{tag}: osv-scanner evidence lacks the vulnerability database identity")
    oc, obs = rec.get("outcome"), rec.get("observations") or []
    if ec is not None and isinstance(ec, int):
        if find_code is not None:
            if ec == find_code and oc != "fail":
                errs.append(f"{tag}: tool exit code {ec} signals findings but outcome is {oc!r}")
            if ec != find_code and oc == "fail":
                errs.append(f"{tag}: outcome 'fail' contradicts tool exit code {ec}")
        if oc == "pass" and obs:
            errs.append(f"{tag}: pass outcome with observations")
    for a in rec.get("assets", []):
        if not (isinstance(a.get("sha256"), str) and HEX64.match(a["sha256"])):
            errs.append(f"{tag}: asset {a.get('path')!r} lacks a sha256")
    return errs


def validate_blocked_external(rec: dict, check: dict, tag: str) -> list[str]:
    """Blocked/aborted records may carry partial tool evidence, but only for a registered external check."""
    if check.get("executor") != "external" or check.get("rule") not in TOOLS:
        return [f"{tag}: external evidence on a check that is not backed by a registered external tool"]
    ext = rec.get("external")
    if not isinstance(ext, dict) or ext.get("tool") != check["rule"]:
        return [f"{tag}: malformed external evidence"]
    return []
