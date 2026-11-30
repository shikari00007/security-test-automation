"""Executable regression generators: unit tests, refusals, and real red/green runs (skipped if toolchain absent)."""
import copy
import datetime as dt
import json

import pytest

from security_runner import regression
from security_runner.dynamic import runner
from security_runner.policy import load_scope
from security_runner.regression_frameworks import common as rfc

PROFILE = {"health_path": "/health", "openapi_path": "/openapi.json"}


@pytest.fixture(scope="module")
def vuln_run(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("dyn")
    with rfc.RunningApp(rfc.fixture_script("vulnerable")) as app:
        port = int(app.url.rsplit(":", 1)[1])
        d = {"authorized_by": "test", "environment": "lab", "targets": [f"127.0.0.1:{port}"], "isolation_confirmed": True,
             "expires": (dt.datetime.now(dt.timezone.utc) + dt.timedelta(hours=1)).isoformat(), "max_rps": 1000}
        (tmp / "s.json").write_text(json.dumps(d))
        return runner.run_dynamic(app.url, load_scope(tmp / "s.json"), PROFILE, {})


def finding(run, cid):
    return copy.deepcopy(next(f for f in run["findings"] if f["check_id"] == cid))


def confirmed(f):
    f["status"] = "confirmed"
    return f


def test_real_dynamic_findings_present(vuln_run):
    assert {"SEC-API-053", "SEC-API-054", "SEC-API-056"} <= {f["check_id"] for f in vuln_run["findings"]}


@pytest.mark.parametrize("fw,ext", [("schemathesis", ".py"), ("playwright", ".py"), ("junit", ".java")])
def test_generators_label_and_only_secure_assertions(vuln_run, tmp_path, fw, ext):
    for cid in ("SEC-API-053", "SEC-API-054", "SEC-API-056"):
        f = finding(vuln_run, cid)
        p = regression.generate(f, tmp_path / "tgt", tmp_path / "o", fw, accept_candidate=True, base_url="http://127.0.0.1:9")
        txt = p.read_text()
        assert p.suffix == ext and "CANDIDATE-DERIVED" in txt and f["id"] in txt and "loopback" in txt
        assert "<script" not in txt and "alert(" not in txt
        q = regression.generate(confirmed(f), tmp_path / "tgt", tmp_path / "o2", fw, base_url="http://127.0.0.1:9")
        assert "CONFIRMED finding" in q.read_text()


def test_candidate_needs_opt_in(vuln_run, tmp_path):
    with pytest.raises(ValueError, match="confirmed"):
        regression.generate(finding(vuln_run, "SEC-API-053"), tmp_path / "tgt", tmp_path, "junit", base_url="http://127.0.0.1:9")


@pytest.mark.parametrize("fw", ["xctest", "espresso"])
def test_xctest_espresso_refused(vuln_run, tmp_path, fw):
    with pytest.raises(ValueError, match="not supported / not executable"):
        regression.generate(confirmed(finding(vuln_run, "SEC-API-053")), tmp_path / "tgt", tmp_path, fw, base_url="http://127.0.0.1:9")
    assert not list(tmp_path.iterdir())


def test_unknown_framework_refused(vuln_run, tmp_path):
    with pytest.raises(ValueError, match="unsupported framework"):
        regression.generate(confirmed(finding(vuln_run, "SEC-API-053")), tmp_path / "tgt", tmp_path, "cypress", base_url="http://127.0.0.1:9")


@pytest.mark.parametrize("url", ["http://example.com", "http://10.0.0.5:80", "https://127.0.0.1", "http://127.0.0.1/x"])
def test_non_loopback_target_refused_at_generate_and_verify(vuln_run, tmp_path, url):
    f = confirmed(finding(vuln_run, "SEC-API-053"))
    with pytest.raises(ValueError):
        regression.generate(f, tmp_path / "tgt", tmp_path, "junit", base_url=url)
    p = regression.generate(f, tmp_path / "tgt", tmp_path, "schemathesis", base_url="http://127.0.0.1:9")
    with pytest.raises(ValueError):
        regression.verify_red_green(p, url, "fixture:fixed", allow_execute=True)


def test_unsafe_path_and_unsupported_check_refused(vuln_run, tmp_path):
    f = confirmed(finding(vuln_run, "SEC-API-053"))
    f["location"]["endpoint"] = 'GET /a"; System.exit(0); //'
    with pytest.raises(ValueError):
        regression.generate(f, tmp_path / "tgt", tmp_path, "junit", base_url="http://127.0.0.1:9")
    g = confirmed(finding(vuln_run, "SEC-API-053"))
    g["check_id"] = "SEC-API-055"
    with pytest.raises(ValueError, match="no executable"):
        regression.generate(g, tmp_path / "tgt", tmp_path, "junit", base_url="http://127.0.0.1:9")


def test_output_inside_target_refused(vuln_run, tmp_path):
    with pytest.raises(ValueError, match="outside the target"):
        regression.generate(confirmed(finding(vuln_run, "SEC-API-053")), tmp_path, tmp_path / "t", "junit",
                            base_url="http://127.0.0.1:9")


def test_browser_static_findings_need_page_path(tmp_path):
    f = {"id": "FIND-X", "check_id": "SEC-WEB-002", "status": "confirmed", "title": "dom", "location": {"path": "a.js", "line": 1},
         "expected_secure_behavior": "text-safe"}
    with pytest.raises(ValueError, match="page_path"):
        regression.generate(f, tmp_path / "tgt", tmp_path, "playwright", base_url="http://127.0.0.1:9")
    p = regression.generate(f, tmp_path / "tgt", tmp_path, "playwright", base_url="http://127.0.0.1:9", options={"page_path": "/page"})
    assert "regr-marker" in p.read_text()
    with pytest.raises(ValueError):          # DOM sink cannot be expressed in junit
        regression.generate(f, tmp_path / "tgt", tmp_path, "junit", base_url="http://127.0.0.1:9", options={"page_path": "/page"})


# ------------------------------------------------------------------ real red/green
T = rfc.discover_tools()
NEED = {
    "schemathesis": bool(T.py),
    "playwright": bool(T.py and T.browsers),
    "junit": bool(T.java and T.javac and T.junit_jar),
}
CASES = [("schemathesis", c) for c in ("SEC-API-053", "SEC-API-054", "SEC-API-056")] + \
        [("playwright", c) for c in ("SEC-API-053", "SEC-API-054", "SEC-API-056")] + \
        [("junit", c) for c in ("SEC-API-053", "SEC-API-054", "SEC-API-056")]


@pytest.mark.parametrize("fw,cid", CASES)
def test_real_red_green(vuln_run, tmp_path, fw, cid):
    if not NEED[fw]:
        pytest.skip(f"{fw} toolchain not installed under {T.root}")
    p = regression.generate(finding(vuln_run, cid), tmp_path / "tgt", tmp_path / "o", fw, accept_candidate=True, base_url="http://127.0.0.1:9")
    res = regression.verify_red_green(p, "fixture:vulnerable", "fixture:fixed", allow_execute=True)
    assert res["status"] == "VERIFIED", res


@pytest.mark.skipif(not NEED["playwright"], reason="playwright toolchain absent")
@pytest.mark.parametrize("cid,page", [("SEC-WEB-001", "/page"), ("SEC-WEB-002", "/page")])
def test_playwright_browser_static_red_green(tmp_path, cid, page):
    f = {"id": "FIND-S" + cid[-3:], "check_id": cid, "status": "confirmed", "title": "t", "location": {"path": "a", "line": 1},
         "expected_secure_behavior": "secure"}
    p = regression.generate(f, tmp_path / "tgt", tmp_path, "playwright", base_url="http://127.0.0.1:9", options={"page_path": page})
    assert regression.verify_red_green(p, "fixture:vulnerable", "fixture:fixed", allow_execute=True)["status"] == "VERIFIED"


@pytest.mark.skipif(not NEED["junit"], reason="java toolchain absent")
def test_generated_test_refuses_non_loopback_at_runtime(vuln_run, tmp_path):
    p = regression.generate(confirmed(finding(vuln_run, "SEC-API-053")), tmp_path / "tgt", tmp_path, "schemathesis", base_url="http://127.0.0.1:9")
    code, out = rfc.run_cmd([T.py or "python3", "-m", "pytest", "-q", "-s", "-p", "no:cacheprovider", p.name], cwd=str(tmp_path),
                            env_extra={"SECURITY_REGR_VERIFY": "1", "SECURITY_LAB_BASE_URL": "http://192.0.2.1:80"}, timeout=60)
    assert "refused" in out and code == 3


def test_blocked_status_when_toolchain_absent(vuln_run, tmp_path, monkeypatch):
    monkeypatch.setenv("SECURITY_REGRESSION_TOOLS", str(tmp_path / "nothing"))
    p = regression.generate(confirmed(finding(vuln_run, "SEC-API-053")), tmp_path / "tgt", tmp_path / "o", "junit", base_url="http://127.0.0.1:9")
    res = regression.verify_red_green(p, "fixture:vulnerable", "fixture:fixed", allow_execute=True)
    assert res["status"] == "BLOCKED" and not res["ok"]
