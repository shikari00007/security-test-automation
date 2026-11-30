"""Re-verification fixes: generated web tests must not kill a user's session; legacy pytest verify red needs a real assertion;
dynamic option ceilings and deadline-capped pacing; optional CA bundle passthrough for the tools installer."""
import json
import subprocess
import sys
import time

import pytest

from security_runner import regression
from security_runner.dynamic.guard import BudgetExceeded, LabClient, ScopeViolation
from security_runner.regression_frameworks import common as rfc
from tests.test_dynamic import scope_for, vuln_srv  # noqa: F401  (fixture)

T = rfc.discover_tools()
DEAD = "http://127.0.0.1:9"
F = {"id": "FIND-0123456789", "check_id": "SEC-API-054", "status": "confirmed", "title": "t",
     "location": {"path": "api/records", "line": 1, "endpoint": "GET /api/records"}, "expected_secure_behavior": "secure"}
JUNIT_OK = """import static org.junit.jupiter.api.Assertions.assertTrue;
import org.junit.jupiter.api.Test;
class OtherPassing { @Test void ok() { assertTrue(true); } }
"""


def _gen(tmp_path, fw, kind_cid="SEC-API-054", **extra):
    f = dict(F, check_id=kind_cid)
    return regression.generate(f, tmp_path / "tgt", tmp_path / "suite", fw, base_url=DEAD, **extra)


def _env(**kw):
    return rfc.scrubbed_env(kw)


# ------------------------------------------------------------------ N1
@pytest.mark.skipif(not T.py, reason="tools venv absent")
@pytest.mark.parametrize("fw", ["schemathesis", "playwright"])
@pytest.mark.parametrize("target", [DEAD, "http://192.0.2.1:80"])
def test_generated_py_test_does_not_kill_the_session_when_target_down(tmp_path, fw, target):
    if fw == "playwright" and not T.browsers:
        pytest.skip("playwright absent")
    p = _gen(tmp_path, fw)
    (p.parent / "test_other.py").write_text("def test_other_passes():\n    assert True\n")
    r = subprocess.run([T.py, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--noconftest", "-rs", str(p.parent)], cwd=str(p.parent),
                       env=_env(SECURITY_LAB_BASE_URL=target), capture_output=True, text=True, timeout=120)
    out = r.stdout + r.stderr
    assert r.returncode == 0, (r.returncode, out[-600:])
    assert "1 passed" in out and "skipped" in out, out[-600:]


@pytest.mark.skipif(not T.py, reason="tools venv absent")
@pytest.mark.parametrize("fw,target,code", [("schemathesis", DEAD, 4), ("playwright", DEAD, 4), ("schemathesis", "http://192.0.2.1:80", 3)])
def test_strict_env_still_hard_exits(tmp_path, fw, target, code):
    if fw == "playwright" and not T.browsers:
        pytest.skip("playwright absent")
    p = _gen(tmp_path, fw)
    r = subprocess.run([T.py, "-m", "pytest", "-q", "-p", "no:cacheprovider", "--noconftest", p.name], cwd=str(p.parent),
                       env=_env(SECURITY_LAB_BASE_URL=target, SECURITY_REGR_VERIFY="1"), capture_output=True, text=True, timeout=120)
    assert r.returncode == code, (r.returncode, (r.stdout + r.stderr)[-400:])


@pytest.mark.skipif(not (T.java and T.javac and T.junit_jar), reason="java toolchain absent")
def test_generated_junit_does_not_kill_the_jvm_when_target_down(tmp_path):
    p = _gen(tmp_path, "junit")
    (p.parent / "OtherPassing.java").write_text(JUNIT_OK)
    out_dir = tmp_path / "cls"
    out_dir.mkdir()
    r = subprocess.run([T.javac, "-cp", str(T.junit_jar), "-d", str(out_dir), str(p), str(p.parent / "OtherPassing.java")], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    for env, want in ((_env(SECURITY_LAB_BASE_URL=DEAD), 0), (_env(SECURITY_LAB_BASE_URL="http://192.0.2.1:80"), 0)):
        r = subprocess.run([T.java, "-jar", str(T.junit_jar), "execute", "--class-path", str(out_dir), f"--select-class={p.stem}", "--select-class=OtherPassing", "--disable-banner",
                            "--details=summary", "--disable-ansi-colors"], env=env, capture_output=True, text=True, timeout=120)
        out = r.stdout + r.stderr
        assert r.returncode == want and "1 containers aborted" in out, (r.returncode, out[-800:])
        assert "1 tests successful" in out


@pytest.mark.skipif(not (T.java and T.javac and T.junit_jar), reason="java toolchain absent")
def test_junit_strict_env_exits_4(tmp_path):
    p = _gen(tmp_path, "junit")
    state, code, out = rfc_run("junit", p)
    assert code == 4 and state == "error", (state, code, out[-300:])


def rfc_run(fw, p):
    from security_runner import regression_frameworks as rf
    return rf.WEB_FRAMEWORKS[fw].run(p, DEAD, T)


@pytest.mark.parametrize("fw", ["schemathesis", "playwright", "junit"])
def test_verify_treats_unreachable_as_error(tmp_path, fw):
    need = {"schemathesis": T.py, "playwright": T.py and T.browsers, "junit": T.java and T.javac and T.junit_jar}[fw]
    if not need:
        pytest.skip(f"{fw} toolchain absent")
    p = _gen(tmp_path, fw)
    res = regression.verify_red_green(p, DEAD, DEAD, allow_execute=True)
    assert res["status"] == "ERROR" and not res["ok"], res


def test_run_functions_set_the_strict_env(tmp_path, monkeypatch):
    from security_runner import regression_frameworks as rf
    seen = []
    monkeypatch.setattr(rfc, "run_cmd", lambda argv, **kw: (seen.append(kw["env_extra"]) or (0, "")))
    tools = rfc.Tools(root=tmp_path, py="/x/python", browsers=tmp_path, junit_jar=tmp_path / "j.jar", java="/x/java", javac="/x/javac")
    for fw in ("schemathesis", "playwright", "junit"):
        rf.WEB_FRAMEWORKS[fw].run(tmp_path / "T.py", DEAD, tools)
    assert seen and all(e.get("SECURITY_REGR_VERIFY") == "1" for e in seen if "SECURITY_LAB_BASE_URL" in e)
    assert sum("SECURITY_LAB_BASE_URL" in e for e in seen) == 3


# ------------------------------------------------------------------ N2
def rfc_fixture(kind):
    import pathlib
    return pathlib.Path(__file__).resolve().parents[1] / "fixtures" / "web-app" / kind


@pytest.fixture(scope="module")
def legacy_test(tmp_path_factory):
    d = tmp_path_factory.mktemp("legacy")
    vuln = rfc_fixture("vulnerable")
    for cid in ("SEC-WEB-001", "SEC-WEB-002", "SEC-WEB-003"):
        hits = regression.observations_for(cid, str(vuln))
        if hits:
            f = {"id": "FIND-0000000001", "check_id": cid, "status": "confirmed", "title": "t",
                 "location": {"path": hits[0][0], "line": hits[0][1]}, "expected_secure_behavior": "secure"}
            return regression.generate(f, vuln, d / "o", "pytest")
    pytest.skip("no legacy-detectable finding in fixture")


def test_legacy_genuine_pair_still_verified(legacy_test):
    res = regression.verify_red_green(legacy_test, rfc_fixture("vulnerable"), rfc_fixture("secure"), allow_execute=True)
    assert res["status"] == "VERIFIED" and res["ok"], res


def test_legacy_nonexistent_vulnerable_dir_rejected(legacy_test, tmp_path):
    with pytest.raises(ValueError, match="not a directory"):
        regression.verify_red_green(legacy_test, tmp_path / "nope", rfc_fixture("secure"), allow_execute=True)
    with pytest.raises(ValueError, match="not a directory"):
        regression.verify_red_green(legacy_test, rfc_fixture("vulnerable"), tmp_path / "nope", allow_execute=True)


def test_legacy_cli_nonexistent_dir_exit_2(legacy_test, tmp_path):
    r = subprocess.run([sys.executable, "-m", "security_runner", "regression", "verify", "--test", str(legacy_test), "--vulnerable",
                        str(tmp_path / "nope"), "--fixed", str(rfc_fixture("secure")), "--allow-execute"], capture_output=True, text=True)
    assert r.returncode == 2 and "not a directory" in r.stderr, (r.returncode, r.stdout, r.stderr)


def test_legacy_empty_dir_not_verified(legacy_test, tmp_path):
    (tmp_path / "empty").mkdir()
    res = regression.verify_red_green(legacy_test, tmp_path / "empty", rfc_fixture("secure"), allow_execute=True)
    assert res["status"] == "NOT_VERIFIED" and not res["ok"]


def test_legacy_crash_is_not_red(legacy_test, tmp_path, monkeypatch):
    """A crash (exit 1 without the assertion marker) on the vulnerable side must not count as red."""
    real = regression.safe_run

    def crashing(argv, **kw):
        if kw.get("extra_env", {}).get("SECURITY_TARGET_ROOT", "").endswith("vulnerable"):
            r = real([sys.executable, "-c", "raise RuntimeError('boom')"], **kw)
            return r
        return real(argv, **kw)
    monkeypatch.setattr(regression, "safe_run", crashing)
    res = regression.verify_red_green(legacy_test, rfc_fixture("vulnerable"), rfc_fixture("secure"), allow_execute=True)
    assert res["status"] != "VERIFIED" and not res["ok"], res


# ------------------------------------------------------------------ L1
@pytest.mark.parametrize("opt,val", [("max_requests", 100001), ("max_rps", 1001), ("max_rps", 0.001), ("max_rps", 1e-9),
                                      ("deadline_s", 3601), ("timeout_s", 301)])
def test_option_ceilings_rejected(tmp_path, vuln_srv, opt, val):  # noqa: F811
    port = vuln_srv.server_address[1]
    with pytest.raises(ScopeViolation, match=opt):
        LabClient(f"http://127.0.0.1:{port}", scope_for(tmp_path, port, **{opt: val}), "r")


@pytest.mark.parametrize("opt,val", [("max_requests", 100000), ("max_rps", 1000), ("max_rps", 0.01), ("deadline_s", 3600), ("timeout_s", 300)])
def test_option_boundaries_accepted(tmp_path, vuln_srv, opt, val):  # noqa: F811
    port = vuln_srv.server_address[1]
    LabClient(f"http://127.0.0.1:{port}", scope_for(tmp_path, port, **{opt: val}), "r")


def test_pacing_sleep_never_passes_the_deadline(tmp_path, vuln_srv):  # noqa: F811
    port = vuln_srv.server_address[1]
    c = LabClient(f"http://127.0.0.1:{port}", scope_for(tmp_path, port, max_rps=0.2, deadline_s=1), "r")
    c.request("GET", "/health")
    t0 = time.monotonic()
    with pytest.raises(BudgetExceeded):
        c.request("GET", "/health")
    assert time.monotonic() - t0 < 2.0 and c.sent == 1


# ------------------------------------------------------------------ (c) RLIMIT_AS of the verify-launched app
def _app_limit(tmp_path, monkeypatch, env_val):
    script = tmp_path / "app.py"
    script.write_text(
        "import argparse, resource, http.server, pathlib\n"
        "p = argparse.ArgumentParser(); p.add_argument('--port', type=int); a = p.parse_args()\n"
        "class H(http.server.BaseHTTPRequestHandler):\n"
        "    def do_GET(self):\n"
        "        b = str(resource.getrlimit(resource.RLIMIT_AS)[0]).encode()\n"
        "        self.send_response(200); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)\n"
        "    def log_message(self, *x): pass\n"
        "http.server.HTTPServer(('127.0.0.1', a.port), H).serve_forever()\n")
    if env_val is None:
        monkeypatch.delenv("SECURITY_REGR_APP_MEM_MB", raising=False)
    else:
        monkeypatch.setenv("SECURITY_REGR_APP_MEM_MB", env_val)
    import urllib.request
    with rfc.RunningApp(script) as app:
        return int(urllib.request.urlopen(app.url + "/").read())


def test_app_rlimit_default_is_2gib(tmp_path, monkeypatch):
    assert _app_limit(tmp_path, monkeypatch, None) == 2048 << 20


def test_app_rlimit_configurable(tmp_path, monkeypatch):
    assert _app_limit(tmp_path, monkeypatch, "4096") == 4096 << 20


@pytest.mark.parametrize("bad", ["0", "-1", "abc", "1", "999999999", "2.5", ""])
def test_app_rlimit_bad_value_falls_back_to_default_or_refuses(tmp_path, monkeypatch, bad):
    with pytest.raises(ValueError, match="SECURITY_REGR_APP_MEM_MB"):
        _app_limit(tmp_path, monkeypatch, bad)


# ------------------------------------------------------------------ (d) CA bundle passthrough for the tools installer
def test_ca_bundle_opt_in(tmp_path, monkeypatch):
    from security_runner.external import install
    monkeypatch.setenv("SSL_CERT_FILE", "/evil/ca.pem")
    monkeypatch.setenv("REQUESTS_CA_BUNDLE", "/evil/ca.pem")
    monkeypatch.delenv("SECURITY_SKILLS_CA_BUNDLE", raising=False)
    env = install.pip_env()
    assert not {"SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "PIP_CERT", "CURL_CA_BUNDLE"} & set(env)
    ca = tmp_path / "corp.pem"
    ca.write_text("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n")
    monkeypatch.setenv("SECURITY_SKILLS_CA_BUNDLE", str(ca))
    env = install.pip_env()
    assert env["PIP_CERT"] == env["SSL_CERT_FILE"] == env["REQUESTS_CA_BUNDLE"] == str(ca.resolve())


@pytest.mark.parametrize("kind", ["missing", "dir", "relative", "empty"])
def test_ca_bundle_must_be_an_existing_absolute_file(tmp_path, monkeypatch, kind):
    from security_runner.external import install
    val = {"missing": str(tmp_path / "nope.pem"), "dir": str(tmp_path), "relative": "corp.pem", "empty": ""}[kind]
    monkeypatch.setenv("SECURITY_SKILLS_CA_BUNDLE", val)
    if kind == "empty":
        assert "PIP_CERT" not in install.pip_env()
        return
    with pytest.raises(install.InstallError, match="SECURITY_SKILLS_CA_BUNDLE"):
        install.pip_env()
