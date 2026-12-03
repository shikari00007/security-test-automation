"""Experimental dynamic testing: checks vs vulnerable/secure loopback servers, guard refusals, manifest verification."""
import copy
import datetime as dt
import json
import secrets
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from security_runner import evidence
from security_runner.dynamic import runner
from security_runner.dynamic.guard import BudgetExceeded, LabClient, ScopeViolation
from security_runner.policy import load_scope

PROFILE = {"login": {"path": "/login", "body": {"tenant_id": "{tenant_id}", "email": "{email}", "password": "{password}"}, "token_field": "token"},
           "auth_header": "Authorization: Bearer {token}", "logout": {"path": "/logout"}, "me": {"path": "/me"},
           "health_path": "/health", "openapi_path": "/openapi.json",
           "resource_templates": [{"name": "item", "path": "/items/{id}", "owner_ids_key": "owner_ids"}],
           "bola_roles": ["admin", "member"], "default_role": "staff",
           "expected_access": {"roles": {"admin": ["x.view", "x.admin"], "member": ["x.view"], "staff": ["x.view"]},
                               "operations": {"GET /things": {"groups": [], "auth_only": True, "unresolved": False},
                                              "GET /me": {"groups": [], "auth_only": True, "unresolved": False},
                                              "GET /items": {"groups": [["x.view"]], "auth_only": False, "unresolved": False},
                                              "GET /admin/stats": {"groups": [["x.admin"]], "auth_only": False, "unresolved": False},
                                              "GET /empties": {"groups": [["x.view"]], "auth_only": False, "unresolved": False}}}}
ALL_CHECKS = ("SEC-API-050", "SEC-API-053", "SEC-API-054", "SEC-API-055", "SEC-API-056", "SEC-API-057", "SEC-API-058", "SEC-WEB-050", "SEC-WEB-052")
IDS = {"tenants": {t: {"tenant_id": f"tenant-{t}", "owner_ids": [f"obj-{t}1", f"obj-{t}2"],
                       "users": {r: {"email": f"{r}.{t}@x.invalid", "password": f"pw-{r}-{t}"} for r in ("admin", "staff", "member")}}
                for t in ("a", "b")}}


def make_server(vuln: bool):
    state = {"tokens": {}, "fails": {}, "roles": {}, "spec": None, "login_resp": None}

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, body=b"{}", extra=None):
            self.send_response(code)
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _hdrs(self):
            h = {}
            if vuln and self.headers.get("Origin"):
                h["Access-Control-Allow-Origin"] = self.headers["Origin"]
            if not vuln:
                h["X-Content-Type-Options"] = "nosniff"
                h["Cache-Control"] = "no-store"
            return h

        def _tok(self):
            return ((self.headers.get("Authorization") or "")[7:] or self.headers.get("X-Lab-Credential", "")
                    or self.headers.get("X-API-Key", ""))

        def _tenant(self):
            tok = self._tok()
            return state["tokens"].get(tok)

        def do_OPTIONS(self):
            self._send(204, b"", self._hdrs())

        def do_GET(self):
            p = self.path.split("?")[0]
            if p == "/health":
                if not vuln and self.headers.get("Host", "").split(":")[0] not in ("127.0.0.1", "localhost"):
                    return self._send(400)
                return self._send(200, b'{"status":"ok"}', self._hdrs())
            if p == "/hdr":
                return self._send(200, b"{}", {"X-Token": "SECRETRESP", "Set-Cookie": "sid=COOKIEVAL; HttpOnly", "X-Plain": "visible"})
            if p == "/redir2":
                return self._send(302, b"", {"Location": "http://u:UPASS@203.0.113.9/evil?token=LOCSECRET&a=1"})
            if p == "/openapi.json" and state["spec"] is not None:
                return self._send(200, json.dumps(state["spec"]).encode())
            if p == "/openapi.json":
                return self._send(200, json.dumps({"paths": {"/health": {"get": {}}, "/things": {"get": {}}, "/me": {"get": {}},
                                                              "/items/{id}": {"get": {}}, "/login": {"post": {}},
                                                              "/health/ready": {"get": {}}, "/admin/stats": {"get": {}},
                                                              "/items": {"get": {}}, "/items/{id}/notes": {"get": {}},
                                                              "/notes/{nid}": {"get": {}}, "/empties": {"get": {}},
                                                              "/empties/{id}": {"get": {}}}}).encode())
            if p == "/health/ready":                       # public readiness probe (found as a false positive on a real app)
                return self._send(200, b'{"ready":true}')
            if p == "/redir":
                return self._send(302, b"", {"Location": "http://203.0.113.9/evil"})
            if p == "/things":
                return self._send(200 if vuln or self._tenant() else 401, b"[]")
            c = self._tenant()
            tok = self._tok()
            role = state["roles"].get(tok)
            if p == "/admin/stats":
                if not c:
                    return self._send(401)
                return self._send(200 if (vuln or role == "admin") else 403, b'{"users": 3}')     # vuln: any authenticated role (BFLA bug)
            if p == "/items":
                if not c:
                    return self._send(401)
                return self._send(200, json.dumps([{"id": f"obj-{c[-1]}{i}"} for i in (1, 2)]).encode())
            if p == "/empties":
                return self._send(200 if c else 401, b'[{"id": "e1"}]')
            if p.startswith("/empties/"):
                return self._send(200 if c else 401, b'{"items": [], "note": null}')
            if p.startswith("/items/") and p.endswith("/notes"):
                pid = p.split("/")[2]
                if not c:
                    return self._send(401)
                if vuln or pid.startswith(f"obj-{c[-1]}"):
                    return self._send(200, json.dumps({"items": [{"id": f"n-{pid}"}]}).encode())
                return self._send(404)
            if p.startswith("/notes/"):
                nid = p.rsplit("/", 1)[1]
                if not c:
                    return self._send(401)
                if vuln or nid.startswith(f"n-obj-{c[-1]}"):
                    return self._send(200, json.dumps({"id": nid, "text": "synthetic"}).encode())
                return self._send(404)
            if p == "/me":
                return self._send(200 if c else 401, b'{"ok":true}', self._hdrs())
            if p.startswith("/items/"):
                pid = p.rsplit("/", 1)[1]
                if not c:
                    return self._send(401)
                if vuln or pid.startswith(f"obj-{c[-1]}"):
                    return self._send(200, json.dumps({"id": pid, "name": "Synthetic"}).encode())
                return self._send(404)
            self._send(404)

        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
            if self.path == "/login":
                email = body.get("email", "")
                state["fails"].setdefault(email, 0)
                ok = body.get("password", "").startswith("pw-")
                if not ok:
                    state["fails"][email] += 1
                    return self._send(429 if (not vuln and state["fails"][email] >= 5) else 401)
                tok = secrets.token_hex(8)
                state["tokens"][tok] = body["tenant_id"]
                state["roles"][tok] = email.split(".")[0]
                return self._send(200, json.dumps(state["login_resp"] or {"token": tok}).encode())
            if self.path == "/logout":
                tok = self._tok()
                if not vuln:
                    state["tokens"].pop(tok, None)
                return self._send(204, b"")
            self._send(404)

    srv = ThreadingHTTPServer(("127.0.0.1", 0), H)
    srv.state = state
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


def scope_for(tmp_path, port, **opts):
    d = {"authorized_by": "test", "environment": "lab", "targets": [f"127.0.0.1:{port}"], "isolation_confirmed": True,
         "expires": (dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=1)).isoformat(), "max_rps": 1000, **opts}
    p = tmp_path / f"scope-{port}.json"
    p.write_text(json.dumps(d))
    return load_scope(p)


FULL = dict(allow_state_changing=True, allow_lockout_test=True)


@pytest.fixture
def vuln_srv():
    s = make_server(True)
    yield s
    s.shutdown()


@pytest.fixture
def secure_srv():
    s = make_server(False)
    yield s
    s.shutdown()


def outcomes(run):
    return {r["check_id"]: (r["outcome"] if r["status"] == "executed" else r["status"]) for r in run["executions"]}


# ---------------------------------------------------------------------------------------- checks
def test_vulnerable_server_fails_every_check(tmp_path, vuln_srv):
    port = vuln_srv.server_address[1]
    run = runner.run_dynamic(f"http://127.0.0.1:{port}", scope_for(tmp_path, port, **FULL), PROFILE, IDS)
    assert outcomes(run) == {c: "fail" for c in ALL_CHECKS}
    assert runner.verify_dynamic_run(run)["valid"]
    assert run["findings"] and all(f["status"] == "candidate" for f in run["findings"])      # never auto-confirmed


def test_secure_server_passes_every_check(tmp_path, secure_srv):
    port = secure_srv.server_address[1]
    run = runner.run_dynamic(f"http://127.0.0.1:{port}", scope_for(tmp_path, port, **FULL), PROFILE, IDS)
    assert outcomes(run) == {c: "pass" for c in ALL_CHECKS}
    assert not run["findings"] and runner.verify_dynamic_run(run)["valid"]


def test_state_changing_checks_blocked_without_scope_permission(tmp_path, vuln_srv):
    port = vuln_srv.server_address[1]
    run = runner.run_dynamic(f"http://127.0.0.1:{port}", scope_for(tmp_path, port), PROFILE, IDS)     # allow_state_changing absent
    o = outcomes(run)
    assert o["SEC-API-050"] == o["SEC-WEB-050"] == o["SEC-WEB-052"] == o["SEC-API-057"] == o["SEC-API-058"] == "blocked"
    assert all(e["method"] in ("GET", "HEAD", "OPTIONS") for e in run["requests"])                   # no POST was ever sent


def test_lockout_check_needs_its_own_consent(tmp_path, vuln_srv):
    port = vuln_srv.server_address[1]
    run = runner.run_dynamic(f"http://127.0.0.1:{port}", scope_for(tmp_path, port, allow_state_changing=True), PROFILE, IDS, ["SEC-WEB-052"])
    assert outcomes(run)["SEC-WEB-052"] == "blocked"


def test_lockout_check_is_bounded(tmp_path, vuln_srv):
    port = vuln_srv.server_address[1]
    run = runner.run_dynamic(f"http://127.0.0.1:{port}", scope_for(tmp_path, port, **FULL), PROFILE, IDS, ["SEC-WEB-052"])
    assert len(run["requests"]) <= 10 and len({e["req_body_sha256"] for e in run["requests"]}) == 1   # one fixed wrong password, <=10 tries


def test_bola_ignores_bare_200_without_the_object(tmp_path):
    """A list endpoint answering 200 [] to another tenant is not a leak (accuracy guard)."""
    s = make_server(True)
    try:
        port = s.server_address[1]
        prof = copy.deepcopy(PROFILE)
        prof["resource_templates"] = [{"name": "things", "path": "/things?x={id}", "owner_ids_key": "owner_ids"}]
        run = runner.run_dynamic(f"http://127.0.0.1:{port}", scope_for(tmp_path, port, **FULL), prof, IDS, ["SEC-API-050"])
        assert outcomes(run)["SEC-API-050"] == "pass"       # 200 [] without the id in the body
    finally:
        s.shutdown()


def test_unknown_check_rejected(tmp_path, vuln_srv):
    port = vuln_srv.server_address[1]
    with pytest.raises(ValueError):
        runner.run_dynamic(f"http://127.0.0.1:{port}", scope_for(tmp_path, port), PROFILE, IDS, ["SEC-WEB-001"])


# ---------------------------------------------------------------------------------------- guard
def test_guard_refuses_non_loopback_and_unlisted_targets(tmp_path):
    with pytest.raises(ScopeViolation, match="loopback"):
        LabClient("http://203.0.113.9:80", scope_for(tmp_path, 1, targets=["203.0.113.9:80"]), "r")
    with pytest.raises(ScopeViolation, match="not listed"):
        LabClient("http://127.0.0.1:9999", scope_for(tmp_path, 1), "r")                 # scope lists 127.0.0.1:1 only
    with pytest.raises(ScopeViolation):
        LabClient("https://127.0.0.1:1", scope_for(tmp_path, 1), "r")                    # https/other schemes
    with pytest.raises(ScopeViolation):
        LabClient("http://user:pw@127.0.0.1:1", scope_for(tmp_path, 1), "r")


def test_guard_refuses_non_lab_environment(tmp_path):
    import json as j
    from security_runner.policy import Scope
    sc = Scope("x", "staging", ("127.0.0.1:1",), "2999-01-01T00:00:00+00:00", True)
    with pytest.raises(ScopeViolation, match="lab-only"):
        LabClient("http://127.0.0.1:1", sc, "r")


def test_guard_refuses_dangerous_requests(tmp_path, vuln_srv):
    port = vuln_srv.server_address[1]
    c = LabClient(f"http://127.0.0.1:{port}", scope_for(tmp_path, port), "r")
    for method, path in [("DELETE", "/x"), ("PUT", "/x"), ("PATCH", "/x"), ("POST", "/login")]:    # POST needs allow_state_changing
        with pytest.raises(ScopeViolation):
            c.request(method, path)
    for bad in ("//evil.invalid/x", "http://evil.invalid/", "/a b", "/a\r\nHost: evil", "relative", "/a\\b"):
        with pytest.raises(ScopeViolation):
            c.request("GET", bad)
    assert c.log == []                                                                           # nothing was sent


def test_redirects_are_never_followed(tmp_path, vuln_srv):
    port = vuln_srv.server_address[1]
    c = LabClient(f"http://127.0.0.1:{port}", scope_for(tmp_path, port), "r")
    r = c.request("GET", "/redir")
    assert r.status == 302 and len(c.log) == 1 and c.log[0]["host"] == f"127.0.0.1:{port}"


def test_request_budget_enforced(tmp_path, vuln_srv):
    port = vuln_srv.server_address[1]
    c = LabClient(f"http://127.0.0.1:{port}", scope_for(tmp_path, port, max_requests=3), "r")
    for _ in range(3):
        c.request("GET", "/health")
    with pytest.raises(BudgetExceeded):
        c.request("GET", "/health")
    run = runner.run_dynamic(f"http://127.0.0.1:{port}", scope_for(tmp_path, port, max_requests=2), PROFILE, IDS, ["SEC-API-053"])
    assert outcomes(run)["SEC-API-053"] in ("blocked",) and len(run["requests"]) <= 2           # exhaustion -> blocked, never pass


def test_unreachable_target_is_blocked_not_passed(tmp_path):
    import socket
    s = socket.socket(); s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]; s.close()         # closed port
    run = runner.run_dynamic(f"http://127.0.0.1:{port}", scope_for(tmp_path, port), PROFILE, IDS, ["SEC-API-055"])
    assert outcomes(run)["SEC-API-055"] == "blocked"


def test_secrets_redacted_in_request_log(tmp_path, secure_srv):
    port = secure_srv.server_address[1]
    run = runner.run_dynamic(f"http://127.0.0.1:{port}", scope_for(tmp_path, port, **FULL), PROFILE, IDS, ["SEC-WEB-050"])
    blob = json.dumps(run)
    assert "pw-staff-a" not in blob and "Bearer " not in blob
    assert any(e["req_headers"].get("Authorization") == "[REDACTED]" for e in run["requests"])


# ---------------------------------------------------------------------------------------- verification
@pytest.fixture
def good_run(tmp_path, vuln_srv):
    port = vuln_srv.server_address[1]
    return runner.run_dynamic(f"http://127.0.0.1:{port}", scope_for(tmp_path, port, **FULL), PROFILE, IDS)


def test_tampered_manifest_rejected(good_run):
    r = copy.deepcopy(good_run)
    r["executions"][0]["outcome"] = "pass"
    assert any("digest mismatch" in e for e in runner.verify_dynamic_run(r)["errors"])


def test_forged_execution_without_requests_rejected_even_if_resealed(good_run):
    r = copy.deepcopy(good_run)
    r["executions"][0].update(status="executed", outcome="pass", request_seqs=[], observations=[], adapter={"id": "x"})
    evidence.seal(r)
    assert any("without valid logged requests" in e for e in runner.verify_dynamic_run(r)["errors"])


def test_request_log_tampering_rejected_even_if_resealed(good_run):
    r = copy.deepcopy(good_run)
    r["requests"][2]["status"] = 599          # guaranteed to differ from the logged value
    evidence.seal(r)
    assert any("hash chain broken" in e for e in runner.verify_dynamic_run(r)["errors"])
    r2 = copy.deepcopy(good_run)
    r2["requests"][0]["host"] = "203.0.113.9:80"
    evidence.seal(r2)
    assert any("host differs" in e for e in runner.verify_dynamic_run(r2)["errors"])


def test_observation_citing_foreign_requests_rejected(good_run):
    r = copy.deepcopy(good_run)
    fail = next(x for x in r["executions"] if x["outcome"] == "fail")
    fail["observations"][0]["request_seqs"] = [len(r["requests"])]       # a request belonging to another check
    if len(fail["request_seqs"]) and len(r["requests"]) in fail["request_seqs"]:
        pytest.skip("only one check made requests")
    evidence.seal(r)
    # re-chain records after editing
    assert any("cites requests" in e or "hash chain" in e for e in runner.verify_dynamic_run(r)["errors"])


def test_confirmed_requires_validation_record(good_run):
    r = copy.deepcopy(good_run)
    r["findings"][0]["status"] = "confirmed"
    evidence.seal(r)
    assert any("validation record" in e for e in runner.verify_dynamic_run(r)["errors"])


def test_hmac_signature(tmp_path, vuln_srv):
    port = vuln_srv.server_address[1]
    r = runner.run_dynamic(f"http://127.0.0.1:{port}", scope_for(tmp_path, port, **FULL), PROFILE, IDS, ["SEC-API-055"], key=b"k")
    assert runner.verify_dynamic_run(r, b"k")["valid"] and not runner.verify_dynamic_run(r, b"other")["valid"]


def test_cli_run_and_verify(tmp_path, vuln_srv):
    from security_runner.cli import main
    port = vuln_srv.server_address[1]
    sc = tmp_path / "scope.json"
    sc.write_text(json.dumps({"authorized_by": "t", "environment": "lab", "targets": [f"127.0.0.1:{port}"], "isolation_confirmed": True,
                              "expires": "2999-01-01T00:00:00+00:00", "max_rps": 1000, **FULL}))
    (tmp_path / "p.json").write_text(json.dumps(PROFILE))
    (tmp_path / "i.json").write_text(json.dumps(IDS))
    out = tmp_path / "out"
    rc = main(["dynamic", "run", "--base-url", f"http://127.0.0.1:{port}", "--scope", str(sc), "--profile-file", str(tmp_path / "p.json"),
               "--identities", str(tmp_path / "i.json"), "--output-dir", str(out)])
    assert rc == 1                                                                   # failing checks -> exit 1
    assert (out / "DYNAMIC-REPORT.md").read_text().startswith("# Dynamic test report (EXPERIMENTAL")
    assert main(["dynamic", "verify", str(out / "dynamic-run.json")]) == 0
    bad = json.loads((out / "dynamic-run.json").read_text())
    bad["executions"][0]["outcome"] = "pass"
    (tmp_path / "bad.json").write_text(json.dumps(bad))
    assert main(["dynamic", "verify", str(tmp_path / "bad.json")]) == 3
    assert main(["dynamic", "run", "--base-url", f"http://127.0.0.1:{port}"]) == 2     # missing required args


# ---------------------------------------------------------------------------------------- role matrix + list-harvest BOLA (SEC-API-057/058)
def _run(tmp_path, srv, ids, prof=PROFILE, **opts):
    port = srv.server_address[1]
    return runner.run_dynamic(f"http://127.0.0.1:{port}", scope_for(tmp_path, port, **(opts or FULL)), prof, IDS, ids)


def test_role_matrix_reports_escalation_only_for_roles_without_permission(tmp_path, vuln_srv):
    run = _run(tmp_path, vuln_srv, ["SEC-API-057"])
    details = [f["observation"]["detail"] for f in run["findings"]]
    assert any("/admin/stats" in d and "staff" in d for d in details) and any("/admin/stats" in d and "member" in d for d in details)
    assert not any("admin " in d.split("answered")[1][:60] and "to admin" in d for d in details)       # admin legitimately holds the permission
    assert any("unauthenticated" in d and "/things" in d for d in details)
    assert all(f["status"] == "candidate" for f in run["findings"])
    assert "NOT TESTED" in next(e for e in run["executions"] if e["check_id"] == "SEC-API-057")["reason"]
    assert runner.verify_dynamic_run(run)["valid"]


def test_role_matrix_secure_server_passes_and_lists_not_tested(tmp_path, secure_srv):
    run = _run(tmp_path, secure_srv, ["SEC-API-057"])
    ex = run["executions"][0]
    assert ex["outcome"] == "pass" and not run["findings"]
    assert "/login" in ex["reason"] or "state-changing" in ex["reason"]                # POST operations are listed, never exercised
    assert all(e["method"] in ("GET", "POST") for e in run["requests"]) and all(e["path"] == "/login" for e in run["requests"] if e["method"] == "POST")


def test_role_matrix_denied_although_granted_is_informational_only(tmp_path, secure_srv):
    prof = copy.deepcopy(PROFILE)
    prof["expected_access"]["operations"]["GET /admin/stats"]["groups"] = [["x.view"]]       # claims everyone may read it; app denies non-admins
    run = _run(tmp_path, secure_srv, ["SEC-API-057"], prof)
    ex = run["executions"][0]
    assert ex["outcome"] == "pass" and not ex["observations"] and "denied although granted: 2" in ex["reason"]


def test_role_matrix_needs_app_declared_expectations(tmp_path, vuln_srv):
    prof = {k: v for k, v in PROFILE.items() if k != "expected_access"}
    run = _run(tmp_path, vuln_srv, ["SEC-API-057"], prof)
    assert outcomes(run)["SEC-API-057"] == "not_applicable"                               # never derives expectations from observed behaviour


def test_list_harvest_bola_finds_leaks_on_item_and_sub_collection_routes(tmp_path, vuln_srv):
    run = _run(tmp_path, vuln_srv, ["SEC-API-058"])
    details = " ".join(f["observation"]["detail"] for f in run["findings"])
    assert "/items" in details and "notes" in details                                   # item route and sub-collection (items -> notes)
    assert "/empties" not in details                                                       # 200 with an empty body is not a leak
    for f in run["findings"]:
        a, b = f["observation"]["request_seqs"]
        assert run["requests"][a - 1]["status"] == 200 and run["requests"][a - 1]["path"] == run["requests"][b - 1]["path"]


def test_list_harvest_bola_secure_and_only_get(tmp_path, secure_srv):
    run = _run(tmp_path, secure_srv, ["SEC-API-058"])
    ex = run["executions"][0]
    assert ex["outcome"] == "pass" and not run["findings"] and "object pairs" in ex["reason"]
    assert {e["method"] for e in run["requests"]} <= {"GET", "POST"} and all(e["path"] == "/login" for e in run["requests"] if e["method"] == "POST")


def test_new_checks_respect_budget_and_never_send_forbidden_methods(tmp_path, vuln_srv):
    port = vuln_srv.server_address[1]
    run = runner.run_dynamic(f"http://127.0.0.1:{port}", scope_for(tmp_path, port, max_requests=12, **FULL), PROFILE, IDS, ["SEC-API-057", "SEC-API-058"])
    assert len(run["requests"]) <= 12 and set(outcomes(run).values()) <= {"blocked", "inconclusive", "fail"}
    assert not {e["method"] for e in run["requests"]} & {"PUT", "PATCH", "DELETE"}
    assert runner.verify_dynamic_run(run)["valid"]
    run0 = runner.run_dynamic(f"http://127.0.0.1:{port}", scope_for(tmp_path, port, max_requests=3), PROFILE, IDS, ["SEC-API-057"])
    assert outcomes(run0)["SEC-API-057"] == "blocked"


def test_new_checks_redact_tokens_and_hash_bodies(tmp_path, secure_srv):
    run = _run(tmp_path, secure_srv, ["SEC-API-057", "SEC-API-058"])
    blob = json.dumps(run)
    assert "Bearer " not in blob and "pw-admin-a" not in blob and "synthetic" not in blob.lower().replace("synthetic data", "")


def test_manifest_verification_rejects_forged_new_check_results(tmp_path, vuln_srv):
    run = _run(tmp_path, vuln_srv, ["SEC-API-057", "SEC-API-058"])
    assert runner.verify_dynamic_run(run)["valid"]
    r = copy.deepcopy(run)
    ex = next(e for e in r["executions"] if e["check_id"] == "SEC-API-057")
    ex["observations"][0]["request_seqs"] = [len(r["requests"]) + 5]
    assert not runner.verify_dynamic_run(evidence.seal(r))["valid"]
    r2 = copy.deepcopy(run)
    next(e for e in r2["executions"] if e["check_id"] == "SEC-API-058")["observations"] = []
    assert any("fail without observations" in e for e in runner.verify_dynamic_run(evidence.seal(r2))["errors"])
    r3 = copy.deepcopy(run)
    r3["requests"][1]["method"] = "DELETE"
    assert any("never be sent" in e for e in runner.verify_dynamic_run(evidence.seal(r3))["errors"])


def test_catalog_entries_for_new_checks():
    from security_runner import catalog
    for cid in ("SEC-API-057", "SEC-API-058"):
        m = catalog.checks()[cid]
        assert (m["executor"], m["mode"], m["maturity"]) == ("builtin-dynamic", "dynamic", "experimental")


# ---------------------------------------------------------------------------------------- expected_access generator (ast, offline)
def test_expected_access_generator_reads_app_declared_intent(tmp_path):
    from security_runner.dynamic.expectations import generate_expected_access, expected_allowed
    (tmp_path / "app/core").mkdir(parents=True)
    (tmp_path / "app/api/v1").mkdir(parents=True)
    (tmp_path / "app/core/permissions.py").write_text(
        '_BASE = {"a.view", "a.edit"}\nROLE_PERMISSIONS: dict = {"boss": frozenset(_BASE | {"a.admin"}), "clerk": frozenset({"a.view"})}\n')
    (tmp_path / "app/api/v1/r.py").write_text(
        'from fastapi import APIRouter, Depends\nrouter = APIRouter(prefix="/api/v1/r")\n'
        '@router.get("")\ndef a(actor=Depends(require_permission("a.view"))): pass\n'
        '@router.get("/stats")\ndef b(actor=Depends(require_permission("a.admin"))): pass\n'
        '@router.get("/any")\ndef c(actor=Depends(require_any_permission("a.admin", "a.edit"))): pass\n'
        '@router.get("/me")\ndef d(actor=Depends(current_actor)): pass\n'
        '@router.get("/odd")\ndef e(actor=Depends(custom_guard)): pass\n'
        '@router.post("/x")\ndef f(actor=Depends(require_permission("a.edit"))): pass\n')
    exp = generate_expected_access(tmp_path)
    assert exp["roles"]["boss"] == ["a.admin", "a.edit", "a.view"] and exp["roles"]["clerk"] == ["a.view"]
    ea = lambda role, k: expected_allowed(exp, role, k)
    assert ea("clerk", "GET /api/v1/r") is True and ea("clerk", "GET /api/v1/r/stats") is False and ea("boss", "GET /api/v1/r/stats") is True
    assert ea("clerk", "GET /api/v1/r/any") is False and ea("boss", "GET /api/v1/r/any") is True and ea("clerk", "GET /api/v1/r/me") is True
    assert ea("clerk", "GET /api/v1/r/odd") is None and ea("clerk", "GET /nope") is None      # unknown guards give no expectation


def test_expected_access_src_in_profile(tmp_path, secure_srv):
    (tmp_path / "app/core").mkdir(parents=True)
    (tmp_path / "app/api/v1").mkdir(parents=True)
    (tmp_path / "app/core/permissions.py").write_text('ROLE_PERMISSIONS = {"admin": frozenset({"x.admin"}), "member": frozenset({"x.view"})}\n')
    (tmp_path / "app/api/v1/r.py").write_text('router = APIRouter()\n@router.get("/admin/stats")\ndef b(a=Depends(require_permission("x.admin"))): pass\n')
    prof = {k: v for k, v in PROFILE.items() if k != "expected_access"} | {"expected_access_src": str(tmp_path)}
    run = _run(tmp_path, secure_srv, ["SEC-API-057"], prof)
    assert outcomes(run)["SEC-API-057"] == "pass"


# ======================================================================================== review fixes (redaction, budgets, hostile input, report, verify, IPv6, roles)
import re as _re
import socket
import time

SPEC_OK = {"paths": {"/health": {"get": {}}, "/things": {"get": {}}, "/login": {"post": {}}}}


def _rechain(run):
    prev = "0" * 64
    for e in run["requests"]:
        e["prev_hash"] = prev
        e["entry_hash"] = evidence.sha256_bytes(evidence.canonical_json({k: v for k, v in e.items() if k != "entry_hash"}) + prev.encode())
        prev = e["entry_hash"]
    return evidence.seal(run)


def _raw_server(behaviour):
    """Loopback TCP server; behaviour(conn) handles one connection (reset / drip). Returns (port, stop)."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)
    stop = threading.Event()

    def loop():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                c, _ = srv.accept()
            except OSError:
                continue
            threading.Thread(target=behaviour, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return srv.getsockname()[1], lambda: (stop.set(), srv.close())


# ---- (a) redaction
def test_custom_auth_header_and_token_are_never_logged(tmp_path, secure_srv):
    port = secure_srv.server_address[1]
    prof = copy.deepcopy(PROFILE) | {"auth_header": "X-Lab-Credential: {token}"}      # name matches no generic pattern: must come from the profile
    run = runner.run_dynamic(f"http://127.0.0.1:{port}", scope_for(tmp_path, port, **FULL), prof, IDS, ["SEC-WEB-050", "SEC-API-056"])
    blob = json.dumps(run)
    for tok in secure_srv.state["tokens"]:
        assert tok not in blob
    assert any(e["req_headers"].get("X-Lab-Credential") == "[REDACTED]" for e in run["requests"])
    assert outcomes(run) == {"SEC-WEB-050": "pass", "SEC-API-056": "pass"}


def test_sensitive_request_and_response_headers_and_urls_redacted(tmp_path, vuln_srv):
    port = vuln_srv.server_address[1]
    c = LabClient(f"http://127.0.0.1:{port}", scope_for(tmp_path, port), "r")
    c.request("GET", "/hdr?token=QSECRET&a=1", headers={"Proxy-Authorization": "PA1", "X-Auth-Token": "XAT", "X-API-Key": "XAK",
                                                        "Cookie": "c=CV", "X-Session-Id": "SID1", "X-Plain-Req": "keepme"})
    c.request("GET", "/redir2")
    blob = json.dumps(c.log)
    for secret in ("QSECRET", "PA1", "XAT", "XAK", "CV\"", "SID1", "SECRETRESP", "COOKIEVAL", "UPASS", "LOCSECRET"):
        assert secret not in blob, secret
    e0 = c.log[0]
    assert e0["path"].startswith("/hdr?") and "token=" in e0["path"]                   # names kept for context, values gone
    assert e0["req_headers"]["X-Plain-Req"] == "keepme" and e0["resp_headers"]["x-plain"] == "visible"
    assert e0["resp_headers"]["x-token"] == "[REDACTED]"
    assert "u:" not in c.log[1]["resp_headers"]["location"] and "203.0.113.9" in c.log[1]["resp_headers"]["location"]


def test_verify_flags_unredacted_sensitive_headers(good_run):
    for name in ("Authorization", "Proxy-Authorization", "Cookie", "X-API-Key", "X-Auth-Token", "X-Custom-Secret", "Session-Id"):
        r = copy.deepcopy(good_run)
        r["requests"][0]["req_headers"][name] = "LEAKED"
        errs = runner.verify_dynamic_run(_rechain(r))["errors"]
        assert any("unredacted" in e for e in errs), name
    r = copy.deepcopy(good_run)
    r["requests"][0]["resp_headers"]["x-token"] = "LEAKED"
    assert any("unredacted" in e for e in runner.verify_dynamic_run(_rechain(r))["errors"])


# ---- (b) budgets
def test_failed_requests_count_against_budget_and_are_logged(tmp_path):
    port, stop = _raw_server(lambda c: c.close())                                      # accepts then resets: no HTTP response
    try:
        c = LabClient(f"http://127.0.0.1:{port}", scope_for(tmp_path, port, max_requests=3), "r")
        for _ in range(3):
            with pytest.raises(Exception) as ei:
                c.request("GET", "/health")
            assert not isinstance(ei.value, BudgetExceeded)
        with pytest.raises(BudgetExceeded):
            c.request("GET", "/health")
        assert len(c.log) == 3 and all(e["status"] == 0 and e.get("error") for e in c.log)
        assert [e["seq"] for e in c.log] == [1, 2, 3]
    finally:
        stop()


def test_deadline_enforced_while_reading_a_slow_body(tmp_path):
    def drip(conn):
        try:
            conn.recv(4096)
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n")
            for _ in range(100):
                conn.sendall(b"x")
                time.sleep(0.2)
        except OSError:
            pass
    port, stop = _raw_server(drip)
    try:
        c = LabClient(f"http://127.0.0.1:{port}", scope_for(tmp_path, port, deadline_s=1, timeout_s=5), "r")
        t0 = time.monotonic()
        with pytest.raises(BudgetExceeded):
            c.request("GET", "/health")
        assert time.monotonic() - t0 < 3.5
        assert len(c.log) == 1 and c.log[0]["status"] == 0
    finally:
        stop()


@pytest.mark.parametrize("opt,val", [("max_rps", 0), ("max_rps", -1), ("max_rps", float("nan")), ("max_rps", float("inf")), ("max_rps", True),
                                      ("max_rps", "5"), ("max_requests", 0), ("max_requests", -5), ("max_requests", True), ("max_requests", "9"),
                                      ("max_requests", 2.5), ("deadline_s", 0), ("deadline_s", -1), ("deadline_s", "10"), ("deadline_s", True),
                                      ("timeout_s", 0), ("timeout_s", None), ("max_response_bytes", 0), ("max_response_bytes", True)])
def test_scope_option_validation(tmp_path, vuln_srv, opt, val):
    port = vuln_srv.server_address[1]
    with pytest.raises(ScopeViolation, match=opt):
        LabClient(f"http://127.0.0.1:{port}", scope_for(tmp_path, port, **{opt: val}), "r")


# ---- (c) hostile input must not lose evidence
@pytest.mark.parametrize("bad", ["/café", "/a​b", "/\u0000x", "/x\x7f"])
def test_non_ascii_and_control_paths_refused_before_sending(tmp_path, vuln_srv, bad):
    port = vuln_srv.server_address[1]
    c = LabClient(f"http://127.0.0.1:{port}", scope_for(tmp_path, port), "r")
    with pytest.raises(ScopeViolation):
        c.request("GET", bad)
    assert c.log == [] and c.sent == 0


@pytest.mark.parametrize("spec", [[1], "x", {"paths": [1, 2]}, {"paths": {"/a": [1], "/b": "x", "/c": None}},
                                  {"paths": {"/café": {"get": {}}, "/ok": {"get": {}}}}, {"paths": {"/h": {"get": "x"}}}])
def test_hostile_openapi_shapes_do_not_crash_the_run(tmp_path, vuln_srv, spec):
    vuln_srv.state["spec"] = spec
    run = _run(tmp_path, vuln_srv, ["SEC-API-053", "SEC-API-057", "SEC-API-058"])
    assert set(outcomes(run)) == {"SEC-API-053", "SEC-API-057", "SEC-API-058"} and runner.verify_dynamic_run(run)["valid"]


@pytest.mark.parametrize("resp", [{"token": {"x": 1}}, {"token": ["a"]}, {"token": ""}, {"token": 5}, [1], "str", {"token": "t" * 5000}])
def test_hostile_login_token_shapes_do_not_crash(tmp_path, secure_srv, resp):
    secure_srv.state["login_resp"] = resp
    run = _run(tmp_path, secure_srv, ["SEC-API-050", "SEC-API-056", "SEC-WEB-050"])
    assert all(v in ("inconclusive", "pass", "blocked") for v in outcomes(run).values()) and runner.verify_dynamic_run(run)["valid"]


def test_failing_check_becomes_blocked_and_log_is_preserved(tmp_path, vuln_srv, monkeypatch):
    from security_runner.dynamic import checks

    def boom(ctx):
        ctx.c.request("GET", "/health")
        raise RuntimeError("kaboom")
    monkeypatch.setitem(checks.REGISTRY, "SEC-API-055", boom)
    run = _run(tmp_path, vuln_srv, ["SEC-API-055", "SEC-API-054"])
    ex = next(e for e in run["executions"] if e["check_id"] == "SEC-API-055")
    assert ex["status"] == "blocked" and "RuntimeError" in ex["reason"]
    assert len(run["requests"]) >= 2 and outcomes(run)["SEC-API-054"] == "fail"


def test_artifacts_written_even_if_self_verify_fails(tmp_path, vuln_srv):
    run = _run(tmp_path, vuln_srv, ["SEC-API-055"])
    out = tmp_path / "out"
    runner.write_artifacts(run, out, {"valid": False, "errors": ["x"]})
    m = json.loads((out / "dynamic-run.json").read_text())
    assert m["run_id"] == run["run_id"] and m["integrity_failed"] is True and m["integrity_errors"] == ["x"]
    assert (out / "DYNAMIC-REPORT.md").read_text().startswith("# Dynamic test report")
    assert "INTEGRITY CHECK FAILED" in (out / "DYNAMIC-REPORT.md").read_text()


# ---- (d) report injection
PAYLOAD = "/x`](//evil.invalid/pwn)<img/src=x>"


def _assert_inert(md):
    assert "<img" not in md and "](//evil" not in md and "`](" not in md


def test_report_escapes_target_controlled_strings():
    f = {"id": "FIND-1", "title": "t", "severity": "high", "confidence": "medium", "status": "candidate",
         "location": {"endpoint": f"GET {PAYLOAD}"}, "observation": {"detail": f"GET {PAYLOAD} returned 200\n# injected heading", "request_seqs": [1]},
         "expected_secure_behavior": "e", "remediation": "r"}
    run = {"run_id": "dyn-1", "target": {"host": "127.0.0.1:1", "environment": "lab"}, "scope": {"authorized_by": f"me {PAYLOAD}", "options": {}},
           "requests": [], "findings": [f],
           "executions": [{"check_id": "SEC-API-053", "status": "blocked", "outcome": None, "request_seqs": [], "reason": f"a|b {PAYLOAD}\n- evil"}]}
    md = runner.render_markdown(run)
    _assert_inert(md)
    assert "\n# injected heading" not in md and "\n- evil" not in md


def test_hostile_spec_path_never_reaches_report_or_requests(tmp_path, vuln_srv):
    vuln_srv.state["spec"] = {"paths": {PAYLOAD: {"get": {}}, "/things": {"get": {}}}}
    run = _run(tmp_path, vuln_srv, ["SEC-API-053"])
    _assert_inert(runner.render_markdown(run))
    assert all("evil.invalid" not in e["path"] for e in run["requests"])


# ---- (e) verify strictness and robustness
def test_verify_requires_loopback_host(good_run):
    r = copy.deepcopy(good_run)
    r["target"]["host"] = "evil.example:80"
    r["scope"]["targets"] = ["evil.example:80"]
    for e in r["requests"]:
        e["host"] = "evil.example:80"
    res = runner.verify_dynamic_run(_rechain(r))
    assert not res["valid"] and any("loopback" in e for e in res["errors"])
    r2 = copy.deepcopy(good_run)                       # a hostname is never resolved by verify: only localhost or IP literals
    for tgt in ("203.0.113.9:80", "example.com:80", "localhost.evil.example:80"):
        r2["target"]["host"] = tgt
        r2["scope"]["targets"] = [tgt]
        assert any("loopback" in e for e in runner.verify_dynamic_run(evidence.seal(r2))["errors"])


def _mut(f):
    def m(r):
        f(r)
        return r
    return m


@pytest.mark.parametrize("mutate", [
    lambda r: r["scope"].pop("options"), lambda r: r.update(scope="x"), lambda r: r.update(scope=None), lambda r: r.update(target=[1]),
    lambda r: r.update(requests=[1]), lambda r: r.update(requests="x"), lambda r: r["scope"].update(options=[1]),
    lambda r: r["scope"].update(targets=5), lambda r: r.update(executions=[1]), lambda r: r["executions"][0].update(request_seqs=5),
    lambda r: r["executions"][0].update(observations=[1]), lambda r: r.update(findings=[1]), lambda r: r.update(findings=5),
    lambda r: r["requests"][0].update(req_headers=[1]), lambda r: r["requests"][0].update(resp_headers=5),
    lambda r: r["scope"]["options"].update(max_requests="x"), lambda r: r.update(target={"host": ["a"]}),
])
def test_verify_handles_malformed_manifests_cleanly(good_run, mutate):
    r = copy.deepcopy(good_run)
    mutate(r)
    try:
        r = evidence.seal(r)                           # resealed so the structural checks (not just the digest) are exercised
    except TypeError:
        pass                                           # evidence.seal itself cannot process this shape; verify must still reject it
    res = runner.verify_dynamic_run(r)
    assert res["valid"] is False and res["errors"]


# ---- (f) CWE metadata
def test_dynamic_check_cwe_metadata_not_deprecated_or_discouraged():
    from security_runner import catalog
    m = catalog.checks()
    assert m["SEC-WEB-050"]["standards"]["cwe"] == ["CWE-1464"]                        # CWE-613 is DEPRECATED (mapping prohibited) since CWE 5.0
    assert "ASVS ids are v4.0.3" in " ".join(m["SEC-WEB-050"]["standards"].get("other", []))
    for cid in ("SEC-API-056", "SEC-API-057"):
        assert not {"CWE-693", "CWE-285", "CWE-613", "CWE-16"} & set(m[cid]["standards"]["cwe"]), cid


# ---- (g) IPv6 + connected address
def _v6_server():
    class S(ThreadingHTTPServer):
        address_family = socket.AF_INET6

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"{}")
    try:
        srv = S(("::1", 0), H)
    except OSError:
        pytest.skip("IPv6 loopback unavailable")
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv


@pytest.mark.parametrize("form", ["[::1]:{p}", "::1:{p}"])
def test_ipv6_loopback_scope_forms_and_connect_ip_recorded(tmp_path, form):
    srv = _v6_server()
    try:
        port = srv.server_address[1]
        sc = scope_for(tmp_path, port, targets=[form.format(p=port)])
        run = runner.run_dynamic(f"http://[::1]:{port}", sc, PROFILE, IDS, ["SEC-API-055"])
        assert run["target"]["connect_ip"] == "::1" and run["target"]["host"] == f"[::1]:{port}"
        assert run["requests"] and runner.verify_dynamic_run(run)["valid"]
    finally:
        srv.shutdown()


def test_connect_ip_recorded_for_ipv4(tmp_path, vuln_srv):
    run = _run(tmp_path, vuln_srv, ["SEC-API-055"])
    assert run["target"]["connect_ip"] == "127.0.0.1"


# ---- (h) configurable default role
def test_default_role_is_configurable_and_generic(tmp_path, secure_srv):
    ids = {"tenants": {t: {"tenant_id": f"tenant-{t}", "owner_ids": [f"obj-{t}1"],
                           "users": {r: {"email": f"{r}.{t}@x.invalid", "password": f"pw-{r}-{t}"} for r in ("admin", "user")}} for t in ("a", "b")}}
    prof = {k: v for k, v in PROFILE.items() if k not in ("default_role", "bola_roles", "expected_access")}
    port = secure_srv.server_address[1]
    run = runner.run_dynamic(f"http://127.0.0.1:{port}", scope_for(tmp_path, port, **FULL), prof, ids, ["SEC-WEB-050", "SEC-API-058"])
    assert outcomes(run) == {"SEC-WEB-050": "pass", "SEC-API-058": "pass"}             # defaults: default_role "user", bola_roles ["admin","user"]


def test_no_domain_specific_role_names_in_shipped_dynamic_code():
    import pathlib
    import security_runner.dynamic as d
    text = " ".join(p.read_text() for p in pathlib.Path(d.__file__).parent.glob("*.py"))
    assert not _re.search(r"receptionist|doctor|patient|clinic", text, _re.I)


def test_cli_dynamic_writes_artifacts_before_exit_3_on_failed_self_verify(tmp_path, vuln_srv, monkeypatch):
    from security_runner import cli
    port = vuln_srv.server_address[1]
    sc = tmp_path / "scope.json"
    sc.write_text(json.dumps({"authorized_by": "t", "environment": "lab", "targets": [f"127.0.0.1:{port}"], "isolation_confirmed": True,
                              "expires": "2999-01-01T00:00:00+00:00", "max_rps": 1000, **FULL}))
    (tmp_path / "p.json").write_text(json.dumps(PROFILE))
    (tmp_path / "i.json").write_text(json.dumps(IDS))
    monkeypatch.setattr(runner, "verify_dynamic_run", lambda run, key=None: {"valid": False, "errors": ["forced"]})
    out = tmp_path / "out"
    rc = cli.main(["dynamic", "run", "--base-url", f"http://127.0.0.1:{port}", "--scope", str(sc), "--profile-file", str(tmp_path / "p.json"),
                   "--identities", str(tmp_path / "i.json"), "--output-dir", str(out), "--checks", "SEC-API-055"])
    assert rc == 3
    m = json.loads((out / "dynamic-run.json").read_text())
    assert m["integrity_failed"] is True and m["requests"]


def test_cli_dynamic_refuses_non_loopback_target_cleanly(tmp_path, capsys, monkeypatch):
    """The guard must refuse a non-loopback target with a clean exit 2 (no traceback) before any socket is opened."""
    import socket
    from security_runner import cli

    def no_net(*a, **k):
        raise AssertionError("network access attempted")
    monkeypatch.setattr(socket, "create_connection", no_net)
    monkeypatch.setattr(socket.socket, "connect", no_net)
    sc = tmp_path / "scope.json"
    sc.write_text(json.dumps({"authorized_by": "t", "environment": "lab", "targets": ["203.0.113.1:8000"], "isolation_confirmed": True,
                              "expires": "2999-01-01T00:00:00+00:00"}))
    (tmp_path / "p.json").write_text("{}")
    (tmp_path / "i.json").write_text("{}")
    rc = cli.main(["dynamic", "run", "--base-url", "http://203.0.113.1:8000", "--scope", str(sc), "--profile-file", str(tmp_path / "p.json"),
                   "--identities", str(tmp_path / "i.json"), "--output-dir", str(tmp_path / "o")])
    assert rc == 2 and "loopback" in capsys.readouterr().err
