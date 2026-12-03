"""Experimental lab-only dynamic checks. All traffic goes through LabClient (scope-enforced, budgeted, logged)."""
from __future__ import annotations

import datetime as _dt
import json
import re
from dataclasses import dataclass, field
from typing import Callable


REGISTRY: dict[str, Callable] = {}
EVIL_ORIGIN = "https://evil.invalid"
PUBLIC_DEFAULT = ("/health", "/healthz", "/ready", "/readyz", "/livez", "/openapi.json", "/docs", "/redoc")   # probes/docs; sub-paths included


@dataclass
class DynResult:
    status: str = "executed"                 # executed | blocked | not_applicable
    outcome: str | None = None               # pass | fail | inconclusive
    reason: str = ""
    observations: list = field(default_factory=list)    # {"detail": str, "request_seqs": [..]}


def dyn_check(check_id):
    def deco(fn):
        REGISTRY[check_id] = fn
        return fn
    return deco


_SPEC_PATH_OK = re.compile(r"^/[A-Za-z0-9._~!$&'()*+,;=:@%/{}-]*$")


def _clean_spec(doc) -> dict:
    """Hostile-input guard: only a dict of path -> dict of method -> dict survives; odd paths are dropped."""
    paths = doc.get("paths") if isinstance(doc, dict) else None
    out = {}
    if isinstance(paths, dict):
        for p, ops in paths.items():
            if not (isinstance(p, str) and len(p) <= 300 and _SPEC_PATH_OK.match(p) and "//" not in p and isinstance(ops, dict)):
                continue
            out[p] = {m: (o if isinstance(o, dict) else {}) for m, o in ops.items() if isinstance(m, str)}
    return {"paths": out}


def _token_from(body: bytes, field_name: str):
    """A bearer token is a short printable string; anything else (objects, numbers, huge values) is ignored."""
    try:
        d = json.loads(body)
    except ValueError:
        return None
    tok = d.get(field_name) if isinstance(d, dict) else None
    return tok if isinstance(tok, str) and 0 < len(tok) < 4096 and tok.isprintable() else None


class Ctx:
    def __init__(self, client, profile: dict, identities: dict):      # client: guard.LabClient (not imported: keeps this module network-free)
        self.c, self.p, self.ids = client, profile, identities
        self._tokens: dict = {}
        self._spec = None
        name = str(self.p.get("auth_header", "Authorization: Bearer {token}")).partition(":")[0].strip().lower()
        if name and hasattr(client, "sensitive"):
            client.sensitive.add(name)                      # the profile's auth header is always redacted, whatever it is called

    def blocked(self, why):
        return DynResult(status="blocked", reason=why)

    def spec(self):
        if self._spec is None:
            r = self.c.request("GET", self.p.get("openapi_path", "/openapi.json"))
            try:
                self._spec = _clean_spec(json.loads(r.body))
            except ValueError:
                self._spec = {"paths": {}}
        return self._spec

    def auth_headers(self, token):
        name, _, tmpl = self.p.get("auth_header", "Authorization: Bearer {token}").partition(":")
        return {name.strip(): tmpl.strip().replace("{token}", token)}

    def login(self, tag, role, password=None):
        tenant = self.ids["tenants"][tag]
        user = tenant["users"][role]
        lg = self.p["login"]
        fill = {"tenant_id": tenant["tenant_id"], "email": user["email"], "password": password if password is not None else user["password"]}
        body = json.dumps({k: (fill[v[1:-1]] if isinstance(v, str) and v.startswith("{") else v) for k, v in lg["body"].items()}).encode()
        return self.c.request("POST", lg["path"], headers={"Content-Type": "application/json"}, body=body)

    def token(self, tag, role):
        key = (tag, role)
        if key not in self._tokens:
            r = self.login(tag, role)
            self._tokens[key] = (_token_from(r.body, self.p["login"]["token_field"]), r.seq)
        return self._tokens[key]


def _seqs(ctx, start):          # sequence numbers of requests made since `start`
    return list(range(start + 1, len(ctx.c.log) + 1))


# ---------------------------------------------------------------------------------------------------------
@dyn_check("SEC-API-056")
def security_headers(ctx: Ctx):
    start, obs = len(ctx.c.log), []
    r = ctx.c.request("GET", ctx.p.get("health_path", "/health"))
    if r.headers.get("x-content-type-options", "").lower() != "nosniff":
        obs.append({"detail": "X-Content-Type-Options: nosniff is missing on the response", "request_seqs": [r.seq]})
    if ctx.c.allow_state and ctx.p.get("me", {}).get("path"):
        tok, _ = ctx.token("a", ctx.p.get("default_role", "user"))
        if tok:
            m = ctx.c.request("GET", ctx.p["me"]["path"], headers=ctx.auth_headers(tok))
            cc = m.headers.get("cache-control", "").lower()
            if m.status == 200 and not ("no-store" in cc or "private" in cc or "no-cache" in cc):
                obs.append({"detail": "authenticated response has no restrictive Cache-Control (no-store/private/no-cache)",
                            "request_seqs": [m.seq]})
    return DynResult(outcome="fail" if obs else "pass", observations=obs)


@dyn_check("SEC-API-055")
def host_header(ctx: Ctx):
    r = ctx.c.request("GET", ctx.p.get("health_path", "/health"), headers={"Host": "evil.invalid"})
    if 200 <= r.status < 300:
        return DynResult(outcome="fail", observations=[{"detail": f"request with a foreign Host header was served (HTTP {r.status}); no Host allow-list",
                                                         "request_seqs": [r.seq]}])
    return DynResult(outcome="pass" if r.status in (400, 403, 404, 421) else "inconclusive",
                     reason="" if r.status in (400, 403, 404, 421) else f"unexpected status {r.status}")


@dyn_check("SEC-API-054")
def cors(ctx: Ctx):
    path, obs = ctx.p.get("health_path", "/health"), []
    r = ctx.c.request("GET", path, headers={"Origin": EVIL_ORIGIN})
    p = ctx.c.request("OPTIONS", path, headers={"Origin": EVIL_ORIGIN, "Access-Control-Request-Method": "GET"})
    for resp, what in ((r, "simple request"), (p, "preflight")):
        acao, acac = resp.headers.get("access-control-allow-origin", ""), resp.headers.get("access-control-allow-credentials", "").lower()
        if acao == EVIL_ORIGIN or (acao == "*" and acac == "true"):
            obs.append({"detail": f"{what}: untrusted Origin is allowed (ACAO={acao!r}, ACAC={acac!r})", "request_seqs": [resp.seq]})
    return DynResult(outcome="fail" if obs else "pass", observations=obs)


@dyn_check("SEC-API-053")
def unauthenticated_access(ctx: Ctx):
    spec = ctx.spec()
    public = set(PUBLIC_DEFAULT) | set(ctx.p.get("public_paths", [])) | {ctx.p.get("login", {}).get("path", "")}
    def is_public(p):
        return any(p == q or p.startswith(q + "/") for q in public if q)
    paths = sorted(p for p, ops in spec.get("paths", {}).items() if "get" in ops and "{" not in p and not is_public(p))[:60]
    if not paths:
        return DynResult(status="not_applicable", reason="no parameterless GET operations found in the OpenAPI document")
    obs, protected = [], 0
    for p in paths:
        r = ctx.c.request("GET", p)
        if r.status == 200:
            obs.append({"detail": f"GET {p} returned 200 without credentials", "request_seqs": [r.seq]})
        elif r.status in (401, 403):
            protected += 1
    if obs:
        return DynResult(outcome="fail", observations=obs)
    return DynResult(outcome="pass" if protected else "inconclusive", reason="" if protected else "no endpoint answered 401/403")


@dyn_check("SEC-API-050")
def bola(ctx: Ctx):
    if not ctx.c.allow_state:
        return ctx.blocked("needs POST (login): scope.allow_state_changing is false")
    templates = ctx.p.get("resource_templates", [])
    if not templates:
        return DynResult(status="not_applicable", reason="profile defines no resource_templates")
    ta, _ = ctx.token("a", "admin")
    tb, _ = ctx.token("b", "admin")
    if not (ta and tb):
        return DynResult(outcome="inconclusive", reason="could not obtain both identities")
    obs, checked = [], 0
    for t in templates:
        for rid in ctx.ids["tenants"]["a"].get(t["owner_ids_key"], [])[:3]:
            path = t["path"].replace("{id}", rid)
            own = ctx.c.request("GET", path, headers=ctx.auth_headers(ta))
            if own.status != 200:
                continue                         # control must succeed or the comparison is meaningless
            other = ctx.c.request("GET", path, headers=ctx.auth_headers(tb))
            checked += 1
            # a bare 200 is not enough (a list endpoint may answer 200 []); require the object's id or an identical non-trivial body
            if other.status == 200 and (rid.encode() in other.body or (other.body == own.body and len(own.body.strip()) > 8)):
                obs.append({"detail": f"identity from tenant B received tenant A's {t['name']} data (HTTP 200 with the same object)",
                            "request_seqs": [own.seq, other.seq]})
    if obs:
        return DynResult(outcome="fail", observations=obs)
    return DynResult(outcome="pass" if checked else "inconclusive", reason="" if checked else "control requests never succeeded")


# ---------------------------------------------------------------------------------------------------------
# Role matrix (BFLA) and generic list-harvest BOLA. Both only send GET (plus the login POSTs every identity needs).
def _fill_query(op: dict) -> str:
    """Synthetic values for REQUIRED query parameters only (so the handler is reachable); never real data."""
    q = []
    for prm in op.get("parameters", []) or []:
        if not isinstance(prm, dict) or prm.get("in") != "query" or not prm.get("required") \
                or not re.fullmatch(r"[A-Za-z0-9_.\[\]-]{1,64}", str(prm.get("name", ""))):
            continue
        sch = prm.get("schema") if isinstance(prm.get("schema"), dict) else {}
        fmt, typ = sch.get("format"), sch.get("type")
        v = (_dt.date.today().isoformat() if fmt == "date" else "00000000-0000-4000-8000-000000000000" if fmt == "uuid"
             else "1" if typ in ("integer", "number") else "true" if typ == "boolean" else "x")
        q.append(f"{prm['name']}={v}")
    return ("?" + "&".join(q)) if q else ""


def _expected(ctx):
    exp = ctx.p.get("expected_access")
    if exp is None and ctx.p.get("expected_access_src"):
        from .expectations import generate_expected_access          # local source read only (ast); never executes the app
        exp = generate_expected_access(ctx.p["expected_access_src"])
    return exp


@dyn_check("SEC-API-057")
def role_matrix(ctx: Ctx):
    if not ctx.c.allow_state:
        return ctx.blocked("needs POST (login): scope.allow_state_changing is false")
    exp = _expected(ctx)
    if not exp:
        return DynResult(status="not_applicable", reason="profile has no expected_access / expected_access_src (expectations must come from the app's declared permissions)")
    from .expectations import expected_allowed
    spec = ctx.spec()
    public = set(PUBLIC_DEFAULT) | set(ctx.p.get("public_paths", [])) | {ctx.p.get("login", {}).get("path", "")}
    paths = sorted(p for p, ops in spec.get("paths", {}).items() if "get" in ops and "{" not in p
                   and not any(p == q or p.startswith(q + "/") for q in public if q))
    users = ctx.ids["tenants"]["a"]["users"]
    roles = [r for r in exp["roles"] if r in users]
    skipped_roles = [r for r in exp["roles"] if r not in users]
    not_tested = sorted(f"{m.upper()} {p}" for p, ops in spec.get("paths", {}).items() for m in ops
                        if m.lower() in ("post", "put", "patch", "delete") and p != ctx.p.get("login", {}).get("path"))
    obs, denied_info, matrix, no_exp, indet, tested = [], [], {}, set(), 0, 0
    toks = {r: ctx.token("a", r)[0] for r in roles}
    if not any(toks.values()):
        return DynResult(outcome="inconclusive", reason="could not obtain any role identity")
    for p in paths:
        key = f"GET {p}"
        q = _fill_query(spec["paths"][p]["get"])
        for role in [None] + roles:
            if role is not None and not toks.get(role):
                continue
            hdr = ctx.auth_headers(toks[role]) if role else {}
            want = False if role is None else expected_allowed(exp, role, key)
            if role is not None and want is None:
                no_exp.add(p)
                continue
            r = ctx.c.request("GET", p + q, headers=hdr)
            tested += 1
            if r.status in (429,) or r.status >= 500:
                indet += 1
                continue
            got = r.status not in (401, 403)
            matrix.setdefault(role or "unauthenticated", {})[p] = r.status
            if got and not want:
                who = role or "an unauthenticated client"
                obs.append({"detail": f"GET {p} answered HTTP {r.status} to {who} although the app's permission map does not grant it "
                                      f"(expected 401/403) - privilege escalation candidate", "request_seqs": [r.seq]})
            elif want and not got:
                denied_info.append(f"{role}:{p}({r.status})")
    note = (f"matrix: {len(roles)} roles + unauthenticated x {len(paths)} GET operations, {tested} requests; "
            f"{len(no_exp)} operation(s) without a usable expectation; {indet} indeterminate (5xx/429); "
            f"informational - denied although granted: {len(denied_info)}"
            + (" [" + ", ".join(denied_info[:12]) + ("..." if len(denied_info) > 12 else "") + "]" if denied_info else "")
            + f"; NOT TESTED (state-changing, listed only): {len(not_tested)} operations"
            + (f"; roles without a seeded user: {skipped_roles}" if skipped_roles else ""))
    if not tested:
        return DynResult(status="not_applicable", reason="no parameterless GET operations in the OpenAPI document")
    if obs:
        return DynResult(outcome="fail", observations=obs, reason=note)
    return DynResult(outcome="pass", reason=note)


_ID_OK = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


def _harvest_ids(body: bytes, cap: int = 3) -> list:
    """Object ids ('id' fields) from a JSON list or from list values of a JSON object (depth-limited)."""
    try:
        data = json.loads(body)
    except ValueError:
        return []
    rows = data if isinstance(data, list) else [x for v in (data.values() if isinstance(data, dict) else []) if isinstance(v, list) for x in v]
    ids = []
    for row in rows:
        if isinstance(row, dict) and "id" in row and isinstance(row["id"], (str, int)) and not isinstance(row["id"], bool):
            v = str(row["id"])
            if _ID_OK.match(v) and v not in ids:
                ids.append(v)
        if len(ids) >= cap:
            break
    return ids


def _nontrivial(body: bytes) -> bool:
    """False for empty bodies and for JSON with no data in it ([] / {"items": []} / {} / nulls)."""
    try:
        d = json.loads(body)
    except ValueError:
        return len(body.strip()) > 8
    def has(x):
        if isinstance(x, dict):
            return any(has(v) for v in x.values())
        if isinstance(x, list):
            return any(has(v) for v in x)
        return x not in (None, "", False, 0)
    return has(d)


def _item_routes(get_paths: list, coll: str) -> list:
    """Item routes paired with a collection path: coll/{x} and coll/{x}/<one static segment> (e.g. .../availability)."""
    out = []
    for p in get_paths:
        if p.startswith(coll + "/{"):
            rest = p[len(coll) + 1:]
            segs = rest.split("/")
            if re.fullmatch(r"\{[^/{}]+\}", segs[0]) and len(segs) <= 2 and "{" not in "".join(segs[1:]):
                out.append(p)
    return out


@dyn_check("SEC-API-058")
def list_harvest_bola(ctx: Ctx):
    if not ctx.c.allow_state:
        return ctx.blocked("needs POST (login): scope.allow_state_changing is false")
    spec = ctx.spec()
    get_paths = sorted(p for p, ops in spec.get("paths", {}).items() if "get" in ops)
    public = set(PUBLIC_DEFAULT) | set(ctx.p.get("public_paths", [])) | {ctx.p.get("login", {}).get("path", "")}
    lists = [p for p in get_paths if "{" not in p and not any(p == q or p.startswith(q + "/") for q in public if q)]
    roles = ctx.p.get("bola_roles", ["admin", "user"])
    caps = int(ctx.p.get("bola_max_pairs", 80))
    per = int(ctx.p.get("harvest_per_collection", 2))
    toks_a = {r: ctx.token("a", r)[0] for r in roles if r in ctx.ids["tenants"]["a"]["users"]}
    toks_b = {r: ctx.token("b", r)[0] for r in roles if r in ctx.ids["tenants"]["b"]["users"]}
    roles = [r for r in roles if toks_a.get(r) and toks_b.get(r)]
    if not roles:
        return DynResult(outcome="inconclusive", reason="could not obtain tenant A and B identities")
    obs, pairs, checked, no_item, no_data, seen = [], 0, 0, [], [], set()
    covered: dict = {}

    def probe(coll_name, template, rid, resolved=None):
        nonlocal pairs, checked
        item_path = re.sub(r"\{[^/{}]+\}", rid, resolved or template, count=1)
        if (template, rid) in seen or pairs >= caps:
            return
        seen.add((template, rid))
        q = _fill_query(spec["paths"].get(template, {}).get("get", {}))
        for role in roles:                              # first role that can read the object as its owner (control must be 200)
            own = ctx.c.request("GET", item_path + q, headers=ctx.auth_headers(toks_a[role]))
            if own.status != 200:
                continue
            other = ctx.c.request("GET", item_path + q, headers=ctx.auth_headers(toks_b[role]))
            pairs += 1
            checked += 1
            covered[coll_name] = covered.get(coll_name, 0) + 1
            if other.status == 200 and _nontrivial(other.body) and (rid.encode() in other.body or other.body == own.body):
                obs.append({"detail": f"tenant B ({role}) received tenant A's object via GET {coll_name} item route (HTTP 200 with the same object id/body); "
                                      f"control as tenant A ({role}) was 200", "request_seqs": [own.seq, other.seq]})
            return

    sub_collections = []
    for coll in lists:
        role = next((r for r in roles), None)
        r = ctx.c.request("GET", coll + _fill_query(spec["paths"][coll]["get"]), headers=ctx.auth_headers(toks_a[role]))
        if r.status != 200:
            alt = [x for x in roles if x != role]
            if not alt:
                continue
            r = ctx.c.request("GET", coll + _fill_query(spec["paths"][coll]["get"]), headers=ctx.auth_headers(toks_a[alt[0]]))
            if r.status != 200:
                continue
        ids = _harvest_ids(r.body, per)
        items = _item_routes(get_paths, coll)
        if not ids:
            no_data.append(coll)
            continue
        if not items:
            no_item.append(coll)
        for rid in ids:
            for ip in items:
                probe(coll, ip, rid)
        # sub-collections of the harvested objects (e.g. /items/{id}/notes): harvest their ids and pair with the item route by name
        for sp in get_paths:
            if sp.startswith(coll + "/{") and sp.count("{") == 1 and sp.rsplit("/", 1)[1] and "{" not in sp.rsplit("/", 1)[1]:
                sub_collections.append((coll, sp, ids[0]))
    for coll, sp, parent in sub_collections:
        name = sp.rsplit("/", 1)[1]
        targets = [(p, p) for p in get_paths if p.count("{") == 1 and p != sp and re.search(r"/" + re.escape(name) + r"/\{[^/{}]+\}$", p)]
        for pid in [parent]:
            spath = re.sub(r"\{[^/{}]+\}", pid, sp, count=1)
            role = roles[0]
            r = ctx.c.request("GET", spath, headers=ctx.auth_headers(toks_a[role]))
            if r.status != 200 and len(roles) > 1:
                r = ctx.c.request("GET", spath, headers=ctx.auth_headers(toks_a[roles[1]]))
            if r.status != 200:
                continue
            nested = [(p, spath + p[len(sp):]) for p in get_paths if p.startswith(sp + "/{") and p.count("{") == 2
                      and re.fullmatch(r"/\{[^/{}]+\}(/[a-z0-9_-]+)?", p[len(sp):])]
            for rid in _harvest_ids(r.body, per):
                for t, res in targets + nested:
                    probe(name, t, rid, None if (t, res) in targets else res)
    if obs:
        return DynResult(outcome="fail", observations=obs, reason=_bola_note(covered, no_item, no_data))
    if not checked:
        return DynResult(outcome="inconclusive", reason="no harvested object could be read by its owner (control never 200). " + _bola_note(covered, no_item, no_data))
    return DynResult(outcome="pass", reason=_bola_note(covered, no_item, no_data))


def _bola_note(covered, no_item, no_data):
    return (f"{sum(covered.values())} A/B object pairs over {len(covered)} resource routes ({', '.join(sorted(covered))}); "
            f"collections without a GET item route (not tested): {sorted(no_item)}; collections with no harvestable ids: {sorted(no_data)}")


@dyn_check("SEC-WEB-050")
def logout_invalidates(ctx: Ctx):
    if not ctx.c.allow_state:
        return ctx.blocked("needs POST (login/logout): scope.allow_state_changing is false")
    me, lo = ctx.p.get("me", {}).get("path"), ctx.p.get("logout", {}).get("path")
    if not (me and lo):
        return DynResult(status="not_applicable", reason="profile defines no me/logout paths")
    r = ctx.login("a", ctx.p.get("default_role", "user"))
    tok = _token_from(r.body, ctx.p["login"]["token_field"])
    if not tok:
        return DynResult(outcome="inconclusive", reason="login failed")
    before = ctx.c.request("GET", me, headers=ctx.auth_headers(tok))
    out = ctx.c.request("POST", lo, headers=ctx.auth_headers(tok))
    after = ctx.c.request("GET", me, headers=ctx.auth_headers(tok))
    if before.status != 200 or not (200 <= out.status < 300):
        return DynResult(outcome="inconclusive", reason="control requests (me before logout / logout) did not succeed")
    if after.status == 200:
        return DynResult(outcome="fail", observations=[{"detail": "session token still accepted after logout", "request_seqs": [before.seq, out.seq, after.seq]}])
    return DynResult(outcome="pass")


@dyn_check("SEC-WEB-052")
def login_lockout(ctx: Ctx):
    if not (ctx.c.allow_state and ctx.c.allow_lockout):
        return ctx.blocked("needs scope.allow_state_changing and scope.allow_lockout_test (bounded, one synthetic account)")
    statuses, seqs = [], []
    for _ in range(10):                          # fixed wrong password, one synthetic account: NOT a guessing attack
        r = ctx.login("b", ctx.p.get("default_role", "user"), password="definitely-not-the-password")
        statuses.append(r.status)
        seqs.append(r.seq)
        if r.status in (423, 429):
            return DynResult(outcome="pass")
    if all(s in (400, 401, 403) for s in statuses):
        return DynResult(outcome="fail", observations=[{"detail": "10 consecutive failed logins for one account were never throttled or locked",
                                                         "request_seqs": seqs}])
    return DynResult(outcome="inconclusive", reason=f"unexpected statuses {sorted(set(statuses))}")
