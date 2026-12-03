"""Runs experimental dynamic checks against an authorized LAB target and produces a sealed, verifiable manifest."""
from __future__ import annotations

import datetime as dt
import hmac
import html
import re
import secrets
import time

from .. import __version__, catalog, evidence
from ..policy import Scope
from .checks import REGISTRY, Ctx, DynResult
from .guard import (BudgetExceeded, LabClient, SAFE_METHODS, ScopeViolation, SENSITIVE_HEADERS, REDACTED, is_sensitive_header,
                    norm_hostport)

ADAPTER = {"id": "builtin-dynamic-lab", "version": __version__, "maturity": "experimental"}
LAST = ("SEC-WEB-052",)                       # the lockout check runs last so it cannot disturb the others


def _now():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def run_dynamic(base_url: str, scope: Scope, profile: dict, identities: dict, check_ids=None, key: bytes | None = None) -> dict:
    run_id = f"dyn-{dt.datetime.now(dt.timezone.utc):%Y%m%dT%H%M%SZ}-{secrets.token_hex(3)}"
    client = LabClient(base_url, scope, run_id)
    ctx = Ctx(client, profile, identities)
    meta = catalog.checks()
    wanted = [c for c in (check_ids or sorted(REGISTRY)) if c in REGISTRY]
    unknown = set(check_ids or []) - set(REGISTRY)
    if unknown:
        raise ValueError(f"unknown or non-dynamic check ids: {sorted(unknown)}")
    order = sorted(wanted, key=lambda c: (c in LAST, c))
    execs, findings = [], []
    for cid in order:
        m = meta[cid]
        rec = {"check_id": cid, "domain": m["domain"], "status": "executed", "outcome": None, "reason": "", "adapter": ADAPTER,
               "started_at": _now(), "ended_at": None, "duration_ms": 0, "request_seqs": [], "observations": []}
        start, t0 = len(client.log), time.monotonic()
        try:
            res = REGISTRY[cid](ctx)
        except ScopeViolation as e:
            res = DynResult(status="blocked", reason=f"scope: {e}")
        except BudgetExceeded as e:
            res = DynResult(status="blocked", reason=f"budget: {e}")
        except Exception as e:                       # any failing check degrades to blocked; the request log is preserved
            res = DynResult(status="blocked", reason=f"check error: {type(e).__name__}")
        seqs = list(range(start + 1, len(client.log) + 1))
        rec.update(ended_at=_now(), duration_ms=int((time.monotonic() - t0) * 1000))
        if res.status == "executed" and (not seqs or res.outcome is None):
            res = DynResult(status="blocked", reason="check produced no requests or no outcome")
        rec.update(status=res.status, reason=res.reason)
        if res.status == "executed":
            rec.update(outcome=res.outcome, request_seqs=seqs, observations=res.observations)
            for ob in res.observations:
                first = client.log[ob["request_seqs"][-1] - 1]
                fid = "FIND-" + evidence.sha256_bytes(f"{cid}|{ob['detail']}".encode())[:10].upper()
                findings.append({"id": fid, "check_id": cid, "domain": m["domain"], "title": m["title"], "severity": m["severity"],
                                 "confidence": m["confidence"], "standards": m["standards"],
                                 "location": {"endpoint": f"{first['method']} {first['path']}"}, "observation": ob,
                                 "remediation": m["remediation"], "expected_secure_behavior": m["expected_secure_behavior"],
                                 "status": "candidate", "verification": None})
        else:
            rec["adapter"] = None
            rec["started_at"] = rec["ended_at"] = None
        execs.append(rec)
    run = {"schema_version": "dynamic-1", "kind": "dynamic-run", "run_id": run_id, "maturity": "experimental",
           "tool": {"name": "security-skills", "version": __version__}, "created_at": _now(),
           "target": {"host": client.hostport, "environment": scope.environment, "connect_ip": client.connect_ip},
           "scope": {"authorized_by": scope.authorized_by, "targets": list(scope.targets), "sha256": scope.raw_sha256,
                     "options": scope.options},
           "catalog_sha256": catalog.catalog_sha256(), "executions": execs, "requests": client.log, "findings": findings}
    return evidence.seal(run, key)


def verify_dynamic_run(run: dict, key: bytes | None = None) -> dict:
    """Structural + cryptographic verification. A dynamic run cannot be re-derived offline, so this proves
    internal consistency and tamper-evidence, not that the traffic really happened. Never raises on malformed input."""
    try:
        return _verify(run, key)
    except (KeyError, TypeError, AttributeError, ValueError, IndexError) as e:
        return {"valid": False, "errors": [f"malformed manifest ({type(e).__name__})"], "structural_only": True}


def _loopback_literal(host: str) -> bool:
    """`localhost` or an IP literal that is loopback. Never resolves names (a verifier must not depend on DNS)."""
    import ipaddress
    h = str(host).strip("[]").lower()
    if h == "localhost":
        return True
    try:
        return ipaddress.ip_address(h).is_loopback
    except ValueError:
        return False


def _verify(run: dict, key: bytes | None) -> dict:
    errors: list[str] = []
    if not isinstance(run, dict) or run.get("kind") != "dynamic-run" or not isinstance(run.get("executions"), list):
        return {"valid": False, "errors": ["not a dynamic run manifest"], "structural_only": True}
    scope, target, reqs = run.get("scope"), run.get("target"), run.get("requests")
    if not (isinstance(scope, dict) and isinstance(scope.get("options"), dict) and isinstance(scope.get("targets"), list)):
        return {"valid": False, "errors": ["scope, scope.options or scope.targets missing or malformed"], "structural_only": True}
    if not (isinstance(target, dict) and isinstance(target.get("host"), str)):
        return {"valid": False, "errors": ["target.host missing or malformed"], "structural_only": True}
    if not isinstance(reqs, list) or not all(isinstance(e, dict) for e in reqs):
        return {"valid": False, "errors": ["malformed request log entry"], "structural_only": True}
    if not all(isinstance(x, dict) for x in run["executions"]) or not all(isinstance(x, dict) for x in (run.get("findings") or [])) \
            or not isinstance(run.get("findings", []), list):
        return {"valid": False, "errors": ["malformed executions or findings"], "structural_only": True}
    body = {k: v for k, v in run.items() if k not in ("manifest_sha256", "signature")}
    if run.get("manifest_sha256") != evidence.sha256_bytes(evidence.canonical_json(body)):
        errors.append("manifest digest mismatch (modified after sealing)")
    if key is not None:
        want = hmac.new(key, str(run.get("manifest_sha256")).encode(), "sha256").hexdigest()
        if not run.get("signature") or not hmac.compare_digest(run["signature"], want):
            errors.append("manifest signature missing or invalid")
    host = target["host"]
    if norm_hostport(host) not in {norm_hostport(t) for t in scope["targets"] if isinstance(t, str)}:
        errors.append("target host is not in the recorded scope targets")
    if not _loopback_literal(host.rpartition(":")[0]):
        errors.append("target host is not a loopback literal (localhost or a loopback IP)")
    if target.get("environment") != "lab":
        errors.append("dynamic runs must be environment=lab")
    prev = "0" * 64
    for i, e in enumerate(reqs, 1):
        for k, v in (e.get("req_headers") or {}).items() if isinstance(e.get("req_headers"), dict) else ():
            if is_sensitive_header(k) and v != REDACTED:
                errors.append(f"request {i}: unredacted sensitive request header {k}")
        for k, v in (e.get("resp_headers") or {}).items() if isinstance(e.get("resp_headers"), dict) else ():
            if is_sensitive_header(k) and v not in (REDACTED, "[cookie attributes only]"):
                errors.append(f"request {i}: unredacted sensitive response header {k}")
        if not isinstance(e.get("req_headers", {}), dict) or not isinstance(e.get("resp_headers", {}), dict):
            errors.append(f"request {i}: malformed headers")
        if e.get("seq") != i:
            errors.append(f"request log: sequence gap at {i}")
        if e.get("host") != host:
            errors.append(f"request {i}: host differs from recorded target")
        if e.get("method") not in SAFE_METHODS | {"POST"}:
            errors.append(f"request {i}: method {e.get('method')} must never be sent")
        if e.get("method") == "POST" and not run["scope"]["options"].get("allow_state_changing"):
            errors.append(f"request {i}: POST without scope.allow_state_changing")
        if not str(e.get("path", "")).startswith("/") or str(e.get("path", "")).startswith("//"):
            errors.append(f"request {i}: invalid path")
        body_e = {k: v for k, v in e.items() if k != "entry_hash"}
        if e.get("prev_hash") != prev or e.get("entry_hash") != evidence.sha256_bytes(evidence.canonical_json(body_e) + prev.encode()):
            errors.append(f"request {i}: hash chain broken")
        prev = e.get("entry_hash", "")
    if len(reqs) > int(run["scope"]["options"].get("max_requests", 300)):
        errors.append("request count exceeds the authorized budget")
    known, p2, seen = catalog.checks(), "0" * 64, set()
    for i, rec in enumerate(run["executions"]):
        cid, tag = rec.get("check_id"), f"execution[{i}] {rec.get('check_id')}"
        m = known.get(cid)
        if not m or m["executor"] != "builtin-dynamic":
            errors.append(f"{tag}: not a registered dynamic check")
            continue
        if cid in seen:
            errors.append(f"{tag}: duplicate")
        seen.add(cid)
        if rec.get("prev_hash") != p2 or rec.get("record_hash") != evidence.record_hash(rec, p2):
            errors.append(f"{tag}: hash chain broken")
        p2 = rec.get("record_hash", "")
        st, oc = rec.get("status"), rec.get("outcome")
        seqs = rec.get("request_seqs", [])
        if st == "executed":
            if oc not in ("pass", "fail", "inconclusive"):
                errors.append(f"{tag}: executed without valid outcome")
            if not seqs or any(not (isinstance(s, int) and 1 <= s <= len(reqs)) for s in seqs):
                errors.append(f"{tag}: executed without valid logged requests")
            if not (rec.get("adapter") or {}).get("id"):
                errors.append(f"{tag}: executed without adapter identity")
            obs = rec.get("observations", [])
            if oc == "fail" and not obs:
                errors.append(f"{tag}: fail without observations")
            if oc != "fail" and obs:
                errors.append(f"{tag}: observations on a non-failing outcome")
            for ob in obs:
                if not ob.get("request_seqs") or any(s not in seqs for s in ob["request_seqs"]):
                    errors.append(f"{tag}: observation cites requests not made by this check")
        else:
            if oc is not None or seqs or rec.get("observations"):
                errors.append(f"{tag}: outcome/evidence on a non-executed check")
    ex = {r.get("check_id"): r for r in run["executions"]}
    for f in run.get("findings", []):
        if (ex.get(f.get("check_id")) or {}).get("outcome") != "fail":
            errors.append(f"finding {f.get('id')}: no failing execution backs it")
        if f.get("status") == "confirmed":
            from ..verification import validation_errors
            errors += [f"finding {f.get('id')}: {e}" for e in validation_errors(f.get("validation"))]
    return {"valid": not errors, "errors": errors, "structural_only": True}


def _md(s, limit: int = 400) -> str:
    """Escape a target-controlled string for Markdown: HTML-escape, backslash-escape Markdown syntax, flatten newlines."""
    t = " ".join(str(s).split())[:limit]
    t = html.escape(t, quote=True)
    return re.sub(r"[`\[\]()|*_#~\\!<>]", lambda m: "\\" + m.group(0), t)


def render_markdown(run: dict) -> str:
    L = [f"# Dynamic test report (EXPERIMENTAL, lab-only)", ""]
    if run.get("integrity_failed"):
        L += ["> **INTEGRITY CHECK FAILED** - this run did not pass self-verification: " + _md("; ".join(run.get("integrity_errors", [])), 800), ""]
    L += [f"- Run {_md(run['run_id'])} against {_md(run['target']['host'])} ({_md(run['target']['environment'])}); scope authorized by {_md(run['scope']['authorized_by'])}",
          f"- Requests sent: {len(run['requests'])} (budget {_md(run['scope']['options'].get('max_requests', 300))})", "",
          "| Check | Status | Outcome | Requests | Note |", "|---|---|---|---|---|"]
    for r in run["executions"]:
        L.append(f"| {_md(r['check_id'])} | {_md(r['status'])} | {_md(r['outcome'] or '-')} | {len(r['request_seqs'])} | {_md(r['reason'], 1500)} |")
    L += ["", "## Findings (candidates - not confirmed vulnerabilities)", ""]
    if not run["findings"]:
        L.append("None from the executed checks. This does not mean the target is secure.")
    for f in run["findings"]:
        L += [f"### {_md(f['id'])} {_md(f['title'])}", f"- Severity {_md(f['severity'])} / confidence {_md(f['confidence'])} / status {_md(f['status'])}",
              f"- Endpoint: {_md(f['location']['endpoint'])}", f"- Observation: {_md(f['observation']['detail'], 800)} (requests {_md(f['observation']['request_seqs'])})",
              f"- Expected: {_md(f['expected_secure_behavior'])}", f"- Remediation: {_md(f['remediation'])}", ""]
    L.append("_Only the checks listed above were run; blocked and unimplemented checks provide no assurance._")
    return "\n".join(L) + "\n"


def write_artifacts(run: dict, out_dir, verification: dict | None = None):
    """Always persist the request log + manifest + report, even when self-verification failed (evidence must not be lost).
    A failed verification is recorded in the (then unsealed-by-design) manifest as integrity_failed/integrity_errors."""
    import json
    from pathlib import Path
    out = Path(out_dir).expanduser().resolve(strict=False)
    out.mkdir(parents=True, exist_ok=True)
    doc = dict(run)
    if verification is not None and not verification.get("valid"):
        doc.update(integrity_failed=True, integrity_errors=list(verification.get("errors", [])))
    (out / "dynamic-run.json").write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n")
    (out / "DYNAMIC-REPORT.md").write_text(render_markdown(doc))
    return out / "dynamic-run.json", out / "DYNAMIC-REPORT.md"
