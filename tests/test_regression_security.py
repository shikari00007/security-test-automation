"""Security hardening of the executable regression generators (injection, wrong-reason reds, execution opt-in,
loopback guard, file handling). Tests that need a toolchain skip when it is absent; the rest run everywhere."""
import ast
import json
import os
import sys
from pathlib import Path

import pytest

from security_runner import cli, evidence, regression
from security_runner import regression_frameworks as rf
from security_runner.regression_frameworks import common as rfc

T = rfc.discover_tools()
NEED = {"schemathesis": bool(T.py), "playwright": bool(T.py and T.browsers),
        "junit": bool(T.java and T.javac and T.junit_jar)}
WEB = ("schemathesis", "playwright", "junit")
BASE = "http://127.0.0.1:9"


def mk(cid="SEC-API-056", fid="FIND-ABCDEF0123", expected="nosniff is set", title="missing nosniff", status="confirmed",
       endpoint="GET /api/records"):
    return {"id": fid, "check_id": cid, "status": status, "title": title, "expected_secure_behavior": expected,
            "domain": "api", "location": {"endpoint": endpoint, "path": "app.py", "line": 3}}


def gen(f, out, fw, **kw):
    kw.setdefault("base_url", BASE)
    return regression.generate(f, out / "tgt-unused", out / "o", fw, **kw)


def verify(p, v, f):
    return regression.verify_red_green(p, v, f, allow_execute=True)


# ------------------------------------------------------------------------------------ 1. code injection
BAD_IDS = ['X"""\nopen("MARK","w").write("1")\n"""', "FIND-1\n", "FIND-1\r", "a b", "../x", "", "-x", "A" * 65,
           "x\\u000aSystem.exit(0)", 'F"', "F'; import os", "F\u2028x"]
EVIL_TEXT = ['"""\nopen("MARK","w").write("1")\n"""\n#', "a\rb", "a\nb", "x\\u000a System.exit(0);", "*/ ${x} </script>",
             "l\u2028s\u2029p\x85q", "end\\N{bogus}", "back\\", "a`b$(id){c}", "\x00\x1b[31m", "é\U0001f600"]


@pytest.mark.parametrize("fw", WEB + ("pytest",))
@pytest.mark.parametrize("bad", BAD_IDS)
def test_unsafe_finding_id_refused(tmp_path, fw, bad):
    f = mk(fid=bad)
    with pytest.raises(ValueError):
        gen(f, tmp_path, fw)
    assert not (tmp_path / "o").exists() or not list((tmp_path / "o").iterdir())


def test_good_ids_accepted(tmp_path):
    for fid in ("FIND-FD3EA3F3A5", "a", "x.y_z-1"):
        assert gen(mk(fid=fid), tmp_path, "junit").is_file()


@pytest.mark.parametrize("field", ["expected_secure_behavior", "title"])
@pytest.mark.parametrize("fw", WEB + ("pytest",))
@pytest.mark.parametrize("evil", EVIL_TEXT)
def test_free_text_cannot_break_out_of_generated_source(tmp_path, fw, field, evil):
    f = mk(cid="SEC-API-056" if fw != "pytest" else "SEC-API-056")
    f[field] = evil
    p = gen(f, tmp_path, fw)
    text = p.read_text(encoding="utf-8")
    assert "\r" not in text and "\u2028" not in text and "\u2029" not in text and "\\u000a" not in text.lower() and "\x85" not in text
    assert text.isascii()
    if p.suffix == ".py":
        tree = ast.parse(text)                                   # old code: SyntaxError / extra statements
        calls = [n.func.id for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)]
        assert "open" not in calls
    else:
        head = text.split("import static", 1)[0].split("\n")
        assert all(ln.startswith("//") or not ln.strip() for ln in head), head
        if NEED["junit"]:
            code, out = rfc.run_cmd([T.javac, "-cp", str(T.junit_jar), "-d", str(tmp_path / "cls"), str(p)],
                                    cwd=str(tmp_path), env_extra={})
            assert code == 0, out


def test_injected_statement_is_not_executed_by_generated_python(tmp_path):
    marker = tmp_path / "PWNED"
    f = mk(expected='a"""\nopen(%r,"w").write("1")\n"""\n#' % str(marker))
    p = gen(f, tmp_path, "schemathesis")
    tree = ast.parse(p.read_text())
    assert "open" not in [n.func.id for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)]


def test_legacy_pytest_template_sanitised(tmp_path):
    marker = tmp_path / "PWNED"
    f = {"id": "FIND-LEG0000001", "check_id": "SEC-WEB-002", "status": "confirmed", "location": {"path": "a.js", "line": 1},
         "title": 'x"\nopen(%r,"w").write("1")\n#' % str(marker),
         "expected_secure_behavior": 'a"""\nopen(%r,"w").write("1")\n"""\n#' % str(marker)}
    p = regression.generate(f, tmp_path / "tgt-unused", tmp_path / "o", "pytest")
    tree = ast.parse(p.read_text())
    assert "open" not in [n.func.id for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)]


def test_one_line_sanitiser():
    s = rfc.one_line('a"b\\c`d$e{f}g\nh\ri\u2028j\x00k é')
    assert s == "a b c d e f g h i j k" and rfc.one_line("x" * 999, 10) == "x" * 10


def test_path_with_trailing_newline_refused(tmp_path):
    with pytest.raises(ValueError):
        gen(mk(endpoint="GET /api/records\n"), tmp_path, "junit")


# ------------------------------------------------------------------------------------ 2. wrong-reason reds
APP_HEAD = '''
import argparse, socket
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
ap = argparse.ArgumentParser(); ap.add_argument("--port", type=int, required=True); a = ap.parse_args()
class H(BaseHTTPRequestHandler):
    def log_message(self, *x): pass
'''
APP_TAIL = '''
    do_GET = do_OPTIONS = do_HEAD = handle_all
ThreadingHTTPServer(("127.0.0.1", a.port), H).serve_forever()
'''
BROKEN = APP_HEAD + '''    def handle_all(self):
        if self.path.startswith("/api"):
            self.request.shutdown(socket.SHUT_RDWR); return
        b = b"{}"
        self.send_response(200); self.send_header("Content-Length", "2"); self.end_headers(); self.wfile.write(b)
''' + APP_TAIL
NOTFOUND = APP_HEAD + '''    def handle_all(self):
        self.send_response(404); self.send_header("Content-Length", "0"); self.end_headers()
''' + APP_TAIL
DENYALL = APP_HEAD + '''    def handle_all(self):
        self.send_response(403); self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Length", "0"); self.end_headers()
''' + APP_TAIL


def free_port():
    import socket
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def app(tmp_path, name, src):
    p = tmp_path / name
    p.write_text(src)
    return str(p)


@pytest.mark.parametrize("fw", WEB)
def test_dead_vulnerable_server_is_not_verified(tmp_path, fw):
    if not NEED[fw]:
        pytest.skip(fw)
    p = gen(mk(), tmp_path, fw)
    res = verify(p, f"http://127.0.0.1:{free_port()}", "fixture:fixed")
    assert res["status"] != "VERIFIED" and not res["ok"], res


@pytest.mark.parametrize("fw", WEB)
def test_connection_dropping_server_is_not_verified(tmp_path, fw):
    if not NEED[fw]:
        pytest.skip(fw)
    p = gen(mk(), tmp_path, fw)
    res = verify(p, app(tmp_path, "broken_app.py", BROKEN), "fixture:fixed")
    assert res["status"] != "VERIFIED" and not res["ok"], res


@pytest.mark.parametrize("fw", WEB)
def test_404_everywhere_vs_403_everywhere_is_not_verified(tmp_path, fw):
    if not NEED[fw]:
        pytest.skip(fw)
    p = gen(mk(), tmp_path, fw)
    res = verify(p, app(tmp_path, "nf_app.py", NOTFOUND), app(tmp_path, "deny_app.py", DENYALL))
    assert res["status"] != "VERIFIED" and not res["ok"], res


def _tools(tmp_path):
    return rfc.Tools(root=tmp_path, py="py", browsers=tmp_path, junit_jar=tmp_path / "j.jar", java="java", javac="javac")


PY_ASSERT = "E   AssertionError: unauthenticated GET answered 200\nREGR_STATUS=200\n"
CASES = {
    "assertion": (1, PY_ASSERT, "failed"),
    "connection error": (1, "E   requests.exceptions.ConnectionError: refused\n", "error"),
    "connection error after probe": (1, "REGR_STATUS=200\nE   playwright._impl._errors.Error: net::ERR_CONNECTION_REFUSED\n", "error"),
    "java connect": (1, "REGR_STATUS=200\n=> java.net.ConnectException: refused\n", "error"),
    "java assertion": (1, "REGR_STATUS=200\n=> org.opentest4j.AssertionFailedError: x ==> expected: <a> but was: <b>\n", "failed"),
    "unreachable exit": (4, "REGR_UNREACHABLE ConnectionRefusedError\n", "error"),
    "assertion without probe": (1, "E   AssertionError: x\n", "error"),
    "pass": (0, "REGR_STATUS=401\n1 passed\n", "ok"),
    "skipped": (0, "1 skipped\n", "error"),
    "timeout": (-1, PY_ASSERT, "error"),
}


@pytest.mark.parametrize("fw", WEB)
@pytest.mark.parametrize("name", list(CASES))
def test_run_separates_assertion_failures_from_transport_errors(tmp_path, monkeypatch, fw, name):
    code, out, want = CASES[name]
    if fw == "junit" and name in ("assertion",):
        out = "REGR_STATUS=200\n=> org.opentest4j.AssertionFailedError: x\n"
    if fw != "junit" and name in ("java assertion", "java connect"):
        pytest.skip("java-only output")
    monkeypatch.setattr(rfc, "run_cmd", lambda argv, **k: (0, "") if argv[0] == "javac" else (code, out))
    state, _, _ = rf.WEB_FRAMEWORKS[fw].run(tmp_path / "t.java" if fw == "junit" else tmp_path / "t.py", BASE, _tools(tmp_path))
    assert state == want


def _stub(monkeypatch, tmp_path, red, green):
    mod = rf.WEB_FRAMEWORKS["junit"]
    p = gen(mk(), tmp_path, "junit")
    queues, calls = {"http://127.0.0.1:9": list(red), "http://127.0.0.1:10": list(green)}, []

    def fake(test, url, tools):
        calls.append(url)
        st, code, out = queues[url].pop(0)
        return st, code, out
    monkeypatch.setattr(mod, "run", fake)
    return p, calls


RED = ("failed", 1, "REGR_STATUS=200 AssertionFailedError")
GREEN = ("ok", 0, "REGR_STATUS=401")


def test_verified_requires_red_twice(tmp_path, monkeypatch):
    p, calls = _stub(monkeypatch, tmp_path, [RED, RED], [GREEN])
    res = verify(p, "http://127.0.0.1:9", "http://127.0.0.1:10")
    assert res["status"] == "VERIFIED" and res["ok"], res
    assert calls.count("http://127.0.0.1:9") == 2 and res["red_http"] == 200 and res["green_http"] == 401


def test_flaky_red_is_not_verified(tmp_path, monkeypatch):
    p, _ = _stub(monkeypatch, tmp_path, [RED, ("ok", 0, "REGR_STATUS=200")], [GREEN])
    res = verify(p, "http://127.0.0.1:9", "http://127.0.0.1:10")
    assert res["status"] != "VERIFIED" and not res["ok"]


@pytest.mark.parametrize("out", ["REGR_STATUS=404 AssertionFailedError", "REGR_STATUS=503 AssertionFailedError",
                                 "AssertionFailedError (no status line)"])
def test_red_without_real_http_response_is_not_verified(tmp_path, monkeypatch, out):
    p, _ = _stub(monkeypatch, tmp_path, [("failed", 1, out)] * 2, [GREEN])
    res = verify(p, "http://127.0.0.1:9", "http://127.0.0.1:10")
    assert res["status"] == "NOT_VERIFIED" and not res["ok"], res


def test_green_404_is_not_verified(tmp_path, monkeypatch):
    p, _ = _stub(monkeypatch, tmp_path, [RED, RED], [("ok", 0, "REGR_STATUS=404")])
    assert not verify(p, "http://127.0.0.1:9", "http://127.0.0.1:10")["ok"]


# ------------------------------------------------------------------------------------ 3. execution opt-in
def test_verify_refuses_without_allow_execute(tmp_path):
    p = gen(mk(), tmp_path, "junit")
    with pytest.raises(ValueError, match="allow-execute"):
        regression.verify_red_green(p, "fixture:vulnerable", "fixture:fixed")


def test_cli_verify_requires_allow_execute(tmp_path, capsys):
    p = gen(mk(), tmp_path, "junit")
    rc = cli.main(["regression", "verify", "--test", str(p), "--vulnerable", "fixture:vulnerable", "--fixed", "fixture:fixed"])
    err = capsys.readouterr().err
    assert rc == 2 and "--allow-execute" in err and "isolation" in err


def test_cli_help_states_loopback_is_not_isolation(capsys):
    with pytest.raises(SystemExit):
        cli.main(["regression", "--help"])
    out = " ".join(capsys.readouterr().out.split())
    assert "--allow-execute" in out and "loopback is not isolation" in out.lower()


PROBE_APP = '''
import argparse, json, os, resource
from http.server import BaseHTTPRequestHandler, HTTPServer
ap = argparse.ArgumentParser(); ap.add_argument("--port", type=int, required=True); a = ap.parse_args()
lim = {n: resource.getrlimit(getattr(resource, "RLIMIT_" + n))[0] for n in ("AS", "CPU", "NOFILE", "FSIZE")}
open(%r, "w").write(json.dumps({"env": dict(os.environ), "lim": lim, "cwd": os.getcwd()}))
class H(BaseHTTPRequestHandler):
    def log_message(self, *x): pass
    def do_GET(self):
        self.send_response(200); self.send_header("Content-Length", "0"); self.end_headers()
HTTPServer(("127.0.0.1", a.port), H).serve_forever()
'''


def test_running_app_gets_scrubbed_env_rlimits_and_fresh_cwd(tmp_path, monkeypatch):
    for k in ("DEMO_SECRET_TOKEN", "PYTHONPATH", "NODE_OPTIONS", "JAVA_TOOL_OPTIONS", "AWS_SECRET_ACCESS_KEY"):
        monkeypatch.setenv(k, "leak")
    dump = tmp_path / "dump.json"
    script = tmp_path / "probe_app.py"
    script.write_text(PROBE_APP % str(dump))
    with rfc.RunningApp(script):
        pass
    d = json.loads(dump.read_text())
    assert not ({"DEMO_SECRET_TOKEN", "PYTHONPATH", "NODE_OPTIONS", "JAVA_TOOL_OPTIONS", "AWS_SECRET_ACCESS_KEY"} & set(d["env"]))
    assert all(v != -1 and v < 2**62 for v in d["lim"].values()), d["lim"]
    assert d["cwd"] != str(tmp_path)


# ------------------------------------------------------------------------------------ 4. loopback guard
BYPASS = ["http://evil.invalid\\@127.0.0.1:9", "http://127.0.0.1:9@evil.invalid", "http://127.0.0.1.evil.invalid",
          "http://evil.invalid#@127.0.0.1", "http://192.0.2.1:80", "http://127.0.0.1:9\n"]


@pytest.mark.parametrize("fw", ["schemathesis", "playwright"])
@pytest.mark.parametrize("bad", BYPASS)
def test_generated_python_guard_refuses_url_parser_differentials(tmp_path, fw, bad):
    if not NEED[fw]:
        pytest.skip(fw)
    p = gen(mk(), tmp_path, fw)
    code, out = rfc.run_cmd([T.py, "-m", "pytest", "-q", "-s", "-p", "no:cacheprovider", p.name], cwd=str(p.parent),
                            env_extra={"SECURITY_REGR_VERIFY": "1", "SECURITY_LAB_BASE_URL": bad}, timeout=60)
    assert code == 3 and "refused" in out, (code, out[-400:])


@pytest.mark.parametrize("bad", ["http://evil.invalid\\@127.0.0.1:9/openapi.json", "http://127.0.0.1:9@evil.invalid/openapi.json"])
def test_generated_schemathesis_guard_refuses_bad_spec_url(tmp_path, bad):
    if not NEED["schemathesis"]:
        pytest.skip("schemathesis")
    p = gen(mk(), tmp_path, "schemathesis")
    code, out = rfc.run_cmd([T.py, "-m", "pytest", "-q", "-s", "-p", "no:cacheprovider", p.name], cwd=str(p.parent),
                            env_extra={"SECURITY_REGR_VERIFY": "1", "SECURITY_LAB_SPEC_URL": bad}, timeout=60)
    assert code == 3 and "refused" in out, (code, out[-400:])


@pytest.mark.parametrize("bad", BYPASS[:2] + BYPASS[4:5])
def test_generated_junit_guard_refuses(tmp_path, bad):
    if not NEED["junit"]:
        pytest.skip("junit")
    p = gen(mk(), tmp_path, "junit")
    state, code, out = rf.WEB_FRAMEWORKS["junit"].run(p, bad, T)
    assert code == 3 and "refused" in out and state == "error", (state, code, out[-400:])


def test_loopback_regex_accepts_plain_urls_only():
    import re
    base = re.compile(rfc.LOOP_BASE_RE)
    for ok in ("http://127.0.0.1:8000", "http://localhost", "http://[::1]:80/", "http://127.0.0.1"):
        assert base.fullmatch(ok), ok
    for bad in BYPASS + ["https://127.0.0.1", "http://127.0.0.1:9/x", "http://127.0.0.1:99999999"]:
        assert not base.fullmatch(bad), bad


# ------------------------------------------------------------------------------------ 5-9
@pytest.mark.parametrize("fw", WEB + ("pytest",))
def test_generate_does_not_follow_symlink(tmp_path, fw):
    out = tmp_path / "o"
    out.mkdir()
    victim = tmp_path / "victim.txt"
    victim.write_text("important")
    probe = gen(mk(), tmp_path, fw) if fw != "pytest" else None
    f = mk() if fw != "pytest" else {"id": "FIND-S1", "check_id": "SEC-WEB-002", "status": "confirmed", "title": "t",
                                    "location": {"path": "a.js", "line": 1}, "expected_secure_behavior": "x"}
    if probe is None:
        name = "test_find_s1.py"
    else:
        name = probe.name
        probe.unlink()
    (out / name).symlink_to(victim)
    with pytest.raises(ValueError, match="symlink"):
        regression.generate(f, tmp_path / "tgt-unused", out, fw, base_url=BASE)
    assert victim.read_text() == "important"


def test_verify_rejects_option_like_test_names(tmp_path):
    p = tmp_path / "-pevil.py"
    p.write_text("# security-skills-framework: schemathesis\n")
    with pytest.raises(ValueError, match="start with"):
        verify(p, "fixture:vulnerable", "fixture:fixed")


@pytest.mark.parametrize("ref", ["fixture:../../x", "fixture:", "fixture:other", "fixture:fixed/../fixed"])
def test_fixture_refs_are_restricted(tmp_path, ref):
    with pytest.raises(ValueError):
        rfc.fixture_script(ref.split(":", 1)[1])


def _results(tmp_path, f, seal=True, key=None):
    run = {"kind": "dynamic", "target": {"host": "127.0.0.1:9", "path": str(tmp_path / "tgt")}, "executions": [], "findings": [f]}
    if seal:
        evidence.seal(run, key)
    p = tmp_path / "run.json"
    p.write_text(json.dumps(run))
    return p, run


def _cli_gen(tmp_path, results, *extra):
    return cli.main(["regression", "generate", "--results", str(results), "--finding", "FIND-ABCDEF0123", "--framework", "junit",
                     "--output-dir", str(tmp_path / "out"), *extra])


def test_confirmed_label_requires_intact_results_file(tmp_path, capsys):
    p, run = _results(tmp_path, mk())
    assert _cli_gen(tmp_path, p) == 0
    run["findings"][0]["status"] = "confirmed"
    run["findings"][0]["title"] = "tampered after sealing"
    p.write_text(json.dumps(run))
    (tmp_path / "out" / "RegressionTest_FIND_ABCDEF0123.java").unlink()
    assert _cli_gen(tmp_path, p) == 2
    assert "integrity" in capsys.readouterr().err and not list((tmp_path / "out").iterdir())


def test_confirmed_label_refused_for_unsealed_results(tmp_path, capsys):
    p, _ = _results(tmp_path, mk(), seal=False)
    assert _cli_gen(tmp_path, p) == 2 and "integrity" in capsys.readouterr().err


def test_hmac_signature_checked_when_key_given(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("REGR_KEY", "k")
    p, run = _results(tmp_path, mk(), key=b"k")
    assert _cli_gen(tmp_path, p, "--hmac-key-env", "REGR_KEY") == 0
    run["signature"] = "0" * 64
    p.write_text(json.dumps(run))
    assert _cli_gen(tmp_path, p, "--hmac-key-env", "REGR_KEY") == 2
