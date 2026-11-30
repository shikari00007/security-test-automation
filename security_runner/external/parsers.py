"""Pure parsers for tool output. They return candidate dicts and NEVER carry secret values.

Severity mapping is deliberately conservative: it only ever lowers or keeps, never raises, the
severity declared by the reviewed check (the caller caps with ``cap_severity``).
"""
from __future__ import annotations

import json
import re

SEV_ORDER = ["info", "low", "medium", "high", "critical"]


class ParseError(ValueError):
    pass


def cap_severity(sev: str, cap: str) -> str:
    return SEV_ORDER[min(SEV_ORDER.index(sev), SEV_ORDER.index(cap))]


def _load(text: str, what: str):
    try:
        return json.loads(text)
    except ValueError as e:
        raise ParseError(f"{what}: output is not valid JSON ({e})")


def cvss_to_severity(score) -> str:
    """CVSS base score -> severity. Missing/unparseable scores map to 'low' (never inflated)."""
    try:
        s = float(score)
    except (TypeError, ValueError):
        return "low"
    if s >= 7.0:
        return "high"        # 'critical' is intentionally not emitted from a tool score alone
    if s >= 4.0:
        return "medium"
    return "low"


# ---------------------------------------------------------------------------- osv-scanner
def parse_osv(text: str) -> dict:
    """-> {"sources": [path...], "packages": [{path,name,version,ecosystem,ids,aliases,severity,score,fixed}]}"""
    d = _load(text, "osv-scanner")
    if not isinstance(d, dict) or not isinstance(d.get("results"), list):
        raise ParseError("osv-scanner: unexpected JSON shape (no 'results' list)")
    sources, pkgs = [], []
    for r in d["results"]:
        src = (r.get("source") or {}).get("path", "")
        if src:
            sources.append(src)
        for p in r.get("packages", []):
            pk = p.get("package", {})
            vulns = p.get("vulnerabilities") or []
            if not vulns:
                continue
            ids = sorted({v.get("id", "") for v in vulns if v.get("id")})
            aliases = sorted({a for v in vulns for a in v.get("aliases", [])} - set(ids))
            scores = [g.get("max_severity") for g in p.get("groups", []) if g.get("max_severity")]
            best = None
            for sc in scores:
                try:
                    best = max(best if best is not None else 0.0, float(sc))
                except (TypeError, ValueError):
                    pass
            pkgs.append({"path": src, "name": pk.get("name", ""), "version": pk.get("version", ""),
                         "ecosystem": pk.get("ecosystem", ""), "ids": ids, "aliases": aliases,
                         "score": best, "severity": cvss_to_severity(best)})
    return {"sources": sorted(set(sources)), "packages": pkgs}


# ---------------------------------------------------------------------------- gitleaks
_RULE = re.compile(r"[^A-Za-z0-9._-]")


def parse_gitleaks(text: str) -> list[dict]:
    """-> [{path,line,rule,entropy}]. Match/Secret/Fingerprint/Commit metadata are dropped on purpose."""
    d = _load(text if text.strip() else "[]", "gitleaks")
    if not isinstance(d, list):
        raise ParseError("gitleaks: unexpected JSON shape (expected a list)")
    out = []
    for r in d:
        if not isinstance(r, dict):
            raise ParseError("gitleaks: malformed finding")
        out.append({"path": r.get("File", ""), "line": int(r.get("StartLine") or 0),
                    "rule": _RULE.sub("_", str(r.get("RuleID", "unknown")))[:80],
                    "entropy": round(float(r.get("Entropy") or 0.0), 2)})
    return out


# ---------------------------------------------------------------------------- semgrep
SEMGREP_SEV = {"ERROR": "medium", "WARNING": "low", "INFO": "info"}


def parse_semgrep(text: str) -> dict:
    """-> {"results": [{path,line,rule,severity,message,cwe}], "errors": [str], "scanned": [path]}"""
    d = _load(text, "semgrep")
    if not isinstance(d, dict) or not isinstance(d.get("results"), list):
        raise ParseError("semgrep: unexpected JSON shape (no 'results' list)")
    res = []
    for r in d["results"]:
        ex = r.get("extra", {})
        rule = str(r.get("check_id", ""))
        i = rule.find("sec-skills.")
        rule = rule[i:] if i >= 0 else rule.rsplit(".", 1)[-1]
        cwe = ex.get("metadata", {}).get("cwe", [])
        res.append({"path": r.get("path", ""), "line": int((r.get("start") or {}).get("line") or 0), "rule": rule,
                    "severity": SEMGREP_SEV.get(str(ex.get("severity", "")).upper(), "low"),
                    "message": str(ex.get("message", ""))[:200], "cwe": cwe if isinstance(cwe, list) else [cwe]})
    errs = [f"{e.get('type', 'error')}: {str(e.get('path', ''))}" for e in d.get("errors", []) if isinstance(e, dict)]
    scanned = list((d.get("paths") or {}).get("scanned", []))
    return {"results": res, "errors": errs, "scanned": scanned}
