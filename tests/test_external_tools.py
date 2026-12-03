"""External tool adapters (osv-scanner, gitleaks, semgrep).

* Unit tests use recorded sample outputs and never need a tool.
* Integration tests run the REAL pinned tools and SKIP when a tool is not installed/ready
  (install with: security-skills tools install all; security-skills tools update-db osv-scanner).
* Negative tests cover fabricated results, checksum mismatch, missing database and network refusal.
"""
import copy
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest

from security_runner import catalog, cli, engine, evidence, sandbox, verification
from security_runner.external import adapters, db as osvdb, install, parsers, registry, runtime, staging
from security_runner.external.verify import validate_external

ROOT = Path(__file__).resolve().parents[1]
FX = ROOT / "fixtures" / "external"


def ready(name):
    return runtime.readiness(name)[0]


need_osv = pytest.mark.skipif(not ready("osv-scanner"), reason="osv-scanner (+ offline DB) not installed")
need_gl = pytest.mark.skipif(not ready("gitleaks"), reason="gitleaks not installed")
need_sg = pytest.mark.skipif(not ready("semgrep"), reason="semgrep not installed")


# ------------------------------------------------------------------ recorded sample outputs
OSV_SAMPLE = json.dumps({"results": [
    {"source": {"path": "/tmp/stage/package-lock.json", "type": "lockfile"}, "packages": [
        {"package": {"name": "lodash", "version": "4.17.15", "ecosystem": "npm"},
         "groups": [{"ids": ["GHSA-35jh-r3h4-6jhm"], "aliases": ["CVE-2021-23337"], "max_severity": "7.2"},
                    {"ids": ["GHSA-29mw-wpgm-hmr9"], "aliases": ["CVE-2020-28500"], "max_severity": "5.3"}],
         "vulnerabilities": [{"id": "GHSA-35jh-r3h4-6jhm", "aliases": ["CVE-2021-23337"]},
                             {"id": "GHSA-29mw-wpgm-hmr9", "aliases": ["CVE-2020-28500"]}]},
        {"package": {"name": "left-pad", "version": "1.3.0", "ecosystem": "npm"}}]},
    {"source": {"path": "/tmp/stage/requirements.txt", "type": "lockfile"}, "packages": [
        {"package": {"name": "jinja2", "version": "3.1.6", "ecosystem": "PyPI"}}]}]})

GITLEAKS_SAMPLE = json.dumps([{
    "RuleID": "github-pat", "Description": "x", "StartLine": 2, "EndLine": 2, "Match": "REDACTED", "Secret": "REDACTED",
    "File": "config.py", "Entropy": 5.27, "Fingerprint": "config.py:github-pat:2"}])

SEMGREP_SAMPLE = json.dumps({"version": "1.187.0", "results": [
    {"check_id": "tmp.ss-sg-x.rules.sec-skills.python.subprocess-shell-true", "path": "app.py",
     "start": {"line": 6, "col": 5}, "extra": {"message": "shell=True", "severity": "WARNING",
                                               "metadata": {"cwe": ["CWE-78"]}, "lines": "requires login"}},
    {"check_id": "sec-skills.js.eval-dynamic", "path": "ui.js", "start": {"line": 3},
     "extra": {"message": "eval", "severity": "ERROR", "metadata": {}}}],
    "errors": [{"type": "PartialParsing", "path": "bad.py"}], "paths": {"scanned": ["app.py", "ui.js"]}})


def test_parse_osv_sample():
    r = parsers.parse_osv(OSV_SAMPLE)
    assert r["sources"] == ["/tmp/stage/package-lock.json", "/tmp/stage/requirements.txt"]
    assert len(r["packages"]) == 1                    # only packages with vulnerabilities become candidates
    p = r["packages"][0]
    assert (p["name"], p["version"], p["ecosystem"]) == ("lodash", "4.17.15", "npm")
    assert p["ids"] == ["GHSA-29mw-wpgm-hmr9", "GHSA-35jh-r3h4-6jhm"] and p["aliases"] == ["CVE-2020-28500", "CVE-2021-23337"]
    assert p["score"] == 7.2 and p["severity"] == "high"


def test_parse_osv_rejects_malformed():
    for bad in ("not json", "[]", '{"results": 3}'):
        with pytest.raises(parsers.ParseError):
            parsers.parse_osv(bad)


def test_severity_mapping_is_conservative():
    assert parsers.cvss_to_severity(9.8) == "high"     # never 'critical' from a tool score alone
    assert parsers.cvss_to_severity(5.0) == "medium"
    assert parsers.cvss_to_severity(None) == "low" and parsers.cvss_to_severity("abc") == "low"
    assert parsers.cap_severity("high", "medium") == "medium" and parsers.cap_severity("low", "high") == "low"
    assert parsers.SEMGREP_SEV == {"ERROR": "medium", "WARNING": "low", "INFO": "info"}


def test_parse_gitleaks_never_carries_secret():
    leaked = json.loads(GITLEAKS_SAMPLE)
    leaked[0].update(Secret="gh" + "p_SHOULDNEVERAPPEAR1234567890abcdefghij", Match="token = gh" + "p_SHOULDNEVERAPPEAR1234567890abcdefghij")
    out = parsers.parse_gitleaks(json.dumps(leaked))
    assert out == [{"path": "config.py", "line": 2, "rule": "github-pat", "entropy": 5.27}]
    assert "SHOULDNEVER" not in json.dumps(out)
    assert parsers.parse_gitleaks("") == [] and parsers.parse_gitleaks("[]") == []
    with pytest.raises(parsers.ParseError):
        parsers.parse_gitleaks('{"a": 1}')


def test_parse_semgrep_sample():
    r = parsers.parse_semgrep(SEMGREP_SAMPLE)
    assert [x["rule"] for x in r["results"]] == ["sec-skills.python.subprocess-shell-true", "sec-skills.js.eval-dynamic"]
    assert [x["severity"] for x in r["results"]] == ["low", "medium"]
    assert r["errors"] and r["scanned"] == ["app.py", "ui.js"]


def test_bundled_ruleset_is_local_and_valid():
    text = (ROOT / "security_runner" / "data" / "semgrep" / "security-skills-rules.yml").read_text()
    assert "http://" not in text and "https://" not in text and "p/" not in text.replace("sec-skills", "")


# ------------------------------------------------------------------ catalog
def test_catalog_entries():
    c = catalog.checks()
    for cid, rule in (("SEC-SC-020", "osv-scanner"), ("SEC-SC-021", "gitleaks"), ("SEC-WEB-100", "semgrep")):
        assert c[cid]["executor"] == "external" and c[cid]["mode"] == "static"
        assert c[cid]["rule"] == rule and c[cid]["maturity"] == "experimental" and rule in registry.TOOLS
    assert catalog.validate_checks() == []


# ------------------------------------------------------------------ installer: checksum / host refusal
def _release_blob(tool_name, payload=b"#!/bin/sh\necho hi\n"):
    t = registry.TOOLS[tool_name]
    a = t.assets[registry.arch()]
    if t.kind == "archive":
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            ti = tarfile.TarInfo(t.member)
            ti.size = len(payload)
            tf.addfile(ti, io.BytesIO(payload))
        return a, buf.getvalue()
    return a, payload


@pytest.fixture
def tmp_tools(tmp_path, monkeypatch):
    monkeypatch.setenv(registry.ENV_TOOLS_DIR, str(tmp_path / "tools"))
    return tmp_path / "tools"


@pytest.mark.parametrize("name", ["osv-scanner", "gitleaks"])
def test_install_refuses_tampered_download(tmp_tools, name):
    a, blob = _release_blob(name)
    t = registry.TOOLS[name]
    sums = f"{a['sha256']}  {a['asset']}\n"           # published checksum agrees with the pin ...

    def fetch(url, *_):
        return sums.encode() if url.endswith(t.sums_asset) else blob      # ... but the bytes served do not
    with pytest.raises(install.ChecksumMismatch):
        install.install(name, fetch=fetch)
    assert not (tmp_tools / name / t.version).exists()


def test_install_refuses_when_published_checksum_differs_from_pin(tmp_tools):
    a, blob = _release_blob("osv-scanner")
    evil = hashlib.sha256(blob).hexdigest()
    sums = f"{evil}  {a['asset']}\n"                   # attacker re-publishes checksum for a malicious asset

    def fetch(url, *_):
        return sums.encode() if url.endswith("SHA256SUMS") else blob
    with pytest.raises(install.ChecksumMismatch, match="differs from the value pinned"):
        install.install("osv-scanner", fetch=fetch)


def test_install_refuses_asset_missing_from_published_sums(tmp_tools):
    with pytest.raises(install.ChecksumMismatch):
        install.install("gitleaks", fetch=lambda url, *_: b"deadbeef  other.tar.gz\n")


def test_install_refuses_semgrep_wheel_mismatch(tmp_tools, monkeypatch):
    def fake_download(spec, dest, py):
        (dest / registry.TOOLS["semgrep"].assets[registry.arch()]["asset"]).write_bytes(b"not the wheel")
    monkeypatch.setattr(install, "_run", lambda cmd, **kw: None)
    with pytest.raises(install.ChecksumMismatch):
        install.install("semgrep", pip_download=fake_download)
    assert not (tmp_tools / "semgrep" / registry.TOOLS["semgrep"].version).exists()


def test_install_unknown_tool_and_host_allowlist(tmp_tools):
    with pytest.raises(install.InstallError):
        install.install("nmap")
    for bad in ("http://github.com/x", "https://evil.example/x", "https://github.com.evil.example/x",
                "https://user@evil.example/x"):
        with pytest.raises(install.InstallError):
            install.default_fetch(bad)


def test_pins_are_exact_and_complete():
    for n, t in registry.TOOLS.items():
        assert re.fullmatch(r"\d+\.\d+\.\d+", t.version)
        for arch_, a in t.assets.items():
            assert re.fullmatch(r"[0-9a-f]{64}", a["sha256"])
            if t.kind != "pip":
                assert a["asset"] in t.base_url + a["asset"] and t.base_url.startswith("https://github.com/")


def test_installer_never_invokes_shell_or_installer_scripts():
    src = (ROOT / "security_runner" / "external" / "install.py").read_text()
    assert "shell=True" not in src and "os.system" not in src
    assert not re.search(r"""["']sudo["']""", src) and not re.search(r"""["'](sh|bash)["']""", src)


# ------------------------------------------------------------------ runtime verification
def test_locate_refuses_tampered_binary(tmp_tools):
    t = registry.TOOLS["gitleaks"]
    root = tmp_tools / "gitleaks" / t.version
    (root / "bin").mkdir(parents=True)
    exe = root / "bin" / "gitleaks"
    exe.write_bytes(b"#!/bin/sh\necho evil\n")
    pin = t.assets[registry.arch()]
    (root / "install.json").write_text(json.dumps({"version": t.version, "asset_sha256": pin["sha256"], "binary": "bin/gitleaks",
                                                   "binary_sha256": hashlib.sha256(b"something else").hexdigest()}))
    with pytest.raises(runtime.ToolUnavailable, match="sha256"):
        runtime.locate("gitleaks", check_version=False)


def test_locate_reports_not_installed(tmp_tools):
    with pytest.raises(runtime.ToolUnavailable, match="not installed"):
        runtime.locate("semgrep")
    ok, why = runtime.readiness("osv-scanner")
    assert not ok and "tools install" in why


# ------------------------------------------------------------------ policy / plan / blocked paths
def _plan(target, **kw):
    from security_runner.discovery import discover
    return engine.build_plan(discover(target), "standard", engine.tool_policy(**kw), "web")


def _item(plan, cid):
    return next(i for i in plan["items"] if i["check_id"] == cid)


def test_default_audit_keeps_external_tools_off(monkeypatch):
    monkeypatch.delenv(runtime.ENV_ENABLE, raising=False)
    plan = _plan(FX / "vulnerable-deps")
    for cid in ("SEC-SC-020", "SEC-SC-021", "SEC-WEB-100"):
        it = _item(plan, cid)
        assert it["status"] == "blocked" and "disabled by policy" in it["reason"]
    assert plan["policy"]["external_tools"] is False and plan["policy"]["network_access"] is False


def test_enabled_but_not_installed_is_blocked_with_reason(tmp_tools):
    plan = _plan(FX / "vulnerable-deps", external="auto")
    for cid in ("SEC-SC-020", "SEC-SC-021", "SEC-WEB-100"):
        it = _item(plan, cid)
        assert it["status"] == "blocked" and "not installed" in it["reason"]


def test_osv_database_missing_is_blocked(monkeypatch):
    fake = runtime.ToolInfo("osv-scanner", "2.7.1", "/nonexistent/osv-scanner", "0" * 64, "x86_64")
    monkeypatch.setattr(runtime, "locate", lambda name, check_version=True: fake)
    monkeypatch.setattr(osvdb, "info", lambda: None)
    monkeypatch.setattr(osvdb, "status", lambda: (False, "osv-scanner vulnerability database not downloaded (run: security-skills tools update-db osv-scanner)"))
    res = adapters.run_external(catalog.checks()["SEC-SC-020"], FX / "vulnerable-deps",
                                ["package-lock.json", "requirements.txt"], "run-x")
    assert res.status == "blocked" and "update-db" in res.reason and res.outcome is None


def test_osv_status_helpers_detect_missing_and_modified_db(tmp_tools):
    ok, why = osvdb.status()
    assert not ok and "update-db" in why
    (tmp_tools / "osv-scanner" / "db" / "osv-scalibr" / "npm").mkdir(parents=True)
    zp = tmp_tools / "osv-scanner" / "db" / "osv-scalibr" / "npm" / "all.zip"
    zp.write_bytes(b"x" * 10)
    osvdb.meta_path().write_text(json.dumps({"downloaded_at": "2026-01-01T00:00:00+00:00",
                                             "ecosystems": {"npm": {"sha256": hashlib.sha256(b"x" * 10).hexdigest(), "bytes": 10}}}))
    assert osvdb.status()[0] and osvdb.info()["ecosystems"]["npm"]
    zp.write_bytes(b"y" * 10)                          # same size, different content
    assert osvdb.info() is None
    zp.write_bytes(b"y" * 11)
    assert not osvdb.status()[0]


def test_missing_tool_never_passes(tmp_tools):
    for cid, files in (("SEC-SC-021", ["config.py"]), ("SEC-WEB-100", ["app.py"])):
        res = adapters.run_external(catalog.checks()[cid], FX / "secure", files, "run-x")
        assert res.status == "blocked" and res.outcome is None and "not installed" in res.reason


def test_refuses_without_network_isolation(monkeypatch):
    monkeypatch.setattr(runtime, "can_isolate_network", lambda: False)
    monkeypatch.delenv(adapters.ENV_ALLOW_NO_ISOLATION, raising=False)
    ok, why = adapters._isolation_ok()
    assert not ok and "network isolation" in why


def test_tool_failure_and_timeout_are_blocked(monkeypatch, tmp_path):
    info = runtime.ToolInfo("gitleaks", "8.30.1", sys.executable, "0" * 64, "x86_64")
    monkeypatch.setattr(adapters, "_isolation_ok", lambda: (True, ""))
    monkeypatch.setattr(runtime, "can_isolate_network", lambda: False)

    def fake(code, timed_out=False, out=""):
        return sandbox.RunResult(argv=[sys.executable], tool_path=sys.executable, exit_code=code, stdout=out, stderr="boom",
                                 timed_out=timed_out, truncated=False, elapsed_s=0.1)
    for rr, frag in ((fake(1), "exit code 1"), (fake(None, True), "timed out"), (fake(127), "exit code 127")):
        monkeypatch.setattr(sandbox, "safe_run", lambda *a, _rr=rr, **k: _rr)
        r, ev = adapters._execute(info, [], tmp_path, str(tmp_path), {}, {0, 77})
        assert isinstance(ev, adapters.ExternalResult) and ev.status == "blocked" and frag in ev.reason


def test_network_is_refused_inside_sandbox():
    if not runtime.can_isolate_network():
        pytest.skip("unshare -rn unavailable")
    code = ("import socket,sys\ns=socket.socket(); s.settimeout(3)\n"
            "try:\n    s.connect(('1.1.1.1', 443)); print('CONNECTED')\nexcept OSError as e:\n    print('REFUSED', e.errno)\n")
    r = sandbox.safe_run([sys.executable, "-c", code], allowed={os.path.basename(sys.executable)},
                         allowed_paths={sys.executable}, no_network=True, timeout=20)
    assert "REFUSED" in r.stdout and "CONNECTED" not in r.stdout


@need_sg
def test_semgrep_cannot_reach_registry_offline():
    """A registry config would need the network: under isolation it must fail, proving no silent network use."""
    info = runtime.locate("semgrep")
    r = sandbox.safe_run([info.path, "scan", "--config", "p/ci", "--metrics=off", "--disable-version-check", "--quiet",
                          str(FX / "secure")], allowed={"semgrep"}, allowed_paths={info.path}, no_network=True,
                         timeout=120, mem_mb=runtime.TOOL_MEM_MB, nproc=None,
                         extra_env=runtime.tool_env("semgrep", str(Path(os.environ.get("TMPDIR", "/tmp")))))
    assert not r.timed_out and r.exit_code not in (0, None)


# ------------------------------------------------------------------ staging safety
def test_staging_hashes_and_ignores_target_controlled_config(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.py").write_text("x = 1\n")
    (src / ".gitleaks.toml").write_text("[allowlist]\npaths=['''.*''']\n")
    (src / "osv-scanner.toml").write_text("x")
    (src / "link.py").symlink_to(src / "a.py")
    dest = tmp_path / "dest"
    dest.mkdir()
    assets, skipped, ignored = staging.stage(src, ["a.py", ".gitleaks.toml", "osv-scanner.toml", "link.py", "../etc/passwd"], dest)
    assert [a["path"] for a in assets] == ["a.py"] and assets[0]["sha256"] == hashlib.sha256(b"x = 1\n").hexdigest()
    assert sorted(ignored) == [".gitleaks.toml", "osv-scanner.toml"]
    assert {s["path"] for s in skipped} == {"link.py", "../etc/passwd"}
    assert not (dest / ".gitleaks.toml").exists()


# ------------------------------------------------------------------ verify_run: fabricated external results
def _builtin_run(target):
    return engine.run_audit(target, "standard", engine.tool_policy(external=False), "web")


def _forge(run, cid="SEC-SC-021", **ext_over):
    """Return a copy of ``run`` where ``cid`` claims an executed pass with fully plausible-looking evidence."""
    run = copy.deepcopy(run)
    rec = next(r for r in run["executions"] if r["check_id"] == cid)
    meta = catalog.checks()[cid]
    t = registry.TOOLS[meta["rule"]]
    pin = t.assets[registry.arch()]
    path = "app.py"
    data = (FX / "secure" / path).read_bytes()
    argv = {"gitleaks": ["gitleaks", "dir", ".", "--redact", "--exit-code", "77"],
            "semgrep": ["semgrep", "scan", "--config", "<rules>", "--metrics=off", "--disable-version-check", "."],
            "osv-scanner": ["osv-scanner", "scan", "source", "--offline", "--offline-vulnerabilities"]}[meta["rule"]]
    ext = {"tool": meta["rule"], "version": t.version, "arch": registry.arch(), "binary_sha256": pin.get("binary_sha256", "1" * 64),
           "argv": argv, "exit_code": 0, "elapsed_s": 0.4, "timed_out": False, "output_sha256": "2" * 64, "output_bytes": 3,
           "network_isolated": True}
    if meta["rule"] == "semgrep":
        ext["ruleset_sha256"] = adapters.ruleset_sha256()
    if meta["rule"] == "osv-scanner":
        ext["db"] = {"sha256": "3" * 64, "downloaded_at": "2026-11-01T00:00:00+00:00"}
    ext.update(ext_over)
    rec.update(status="executed", outcome="pass", reason="", adapter={"id": f"external:{meta['rule']}", "version": t.version},
               started_at="2026-11-01T00:00:00+00:00", ended_at="2026-11-01T00:00:01+00:00", external=ext,
               assets=[{"path": path, "sha256": hashlib.sha256(data).hexdigest(), "bytes": len(data)}])
    return evidence.seal(run)


@pytest.fixture(scope="module")
def base_run():
    return _builtin_run(FX / "secure")


def test_forged_run_with_complete_evidence_is_structurally_accepted_baseline(base_run):
    """Sanity: the forge helper itself produces a record the structural verifier accepts, so every
    rejection below is attributable to the single field that was changed."""
    assert verification.verify_run(_forge(base_run), FX / "secure")["valid"]


def test_fabricated_external_result_without_evidence_rejected(base_run):
    run = copy.deepcopy(base_run)
    rec = next(r for r in run["executions"] if r["check_id"] == "SEC-SC-021")
    rec.update(status="executed", outcome="pass", reason="", adapter={"id": "external:gitleaks"},
               started_at="2026-11-01T00:00:00+00:00", ended_at="2026-11-01T00:00:01+00:00",
               assets=[{"path": "app.py", "sha256": hashlib.sha256((FX / "secure" / "app.py").read_bytes()).hexdigest(),
                        "bytes": (FX / "secure" / "app.py").stat().st_size}])
    res = verification.verify_run(evidence.seal(run), FX / "secure")
    assert not res["valid"] and any("lacks execution evidence" in e for e in res["errors"])


@pytest.mark.parametrize("over,frag", [
    ({"tool": "nmap"}, "does not match the check's tool"),
    ({"version": "9.9.9"}, "not the pinned version"),
    ({"binary_sha256": "f" * 64}, "pinned"),
    ({"binary_sha256": "zz"}, "not a sha256"),
    ({"exit_code": 5}, "exit code"),
    ({"exit_code": None}, "missing 'exit_code'"),
    ({"exit_code": 77}, "signals findings"),
    ({"timed_out": True}, "timed-out"),
    ({"argv": ["gitleaks", "dir", "."]}, "required safety flag --redact"),
    ({"argv": ["curl", "dir", ".", "--redact"]}, "argv must be a list starting with the tool name"),
    ({"argv": ["gitleaks", "--redact", "-v"]}, "forbidden flag"),
    ({"output_sha256": ""}, "missing 'output_sha256'"),
    ({"elapsed_s": -1}, "elapsed"),
    ({"network_isolated": False}, "network isolation"),
])
def test_forged_gitleaks_record_variants_rejected(base_run, over, frag):
    res = verification.verify_run(_forge(base_run, **over), FX / "secure")
    assert not res["valid"] and any(frag in e for e in res["errors"]), res["errors"]


def test_forged_semgrep_ruleset_and_config_rejected(base_run):
    res = verification.verify_run(_forge(base_run, "SEC-WEB-100", ruleset_sha256="a" * 64), FX / "secure")
    assert any("ruleset_sha256 differs" in e for e in res["errors"])
    res = verification.verify_run(_forge(base_run, "SEC-WEB-100", argv=["semgrep", "scan", "--config", "p/default",
                                                                        "--metrics=off", "--disable-version-check"]), FX / "secure")
    assert any("bundled local ruleset" in e for e in res["errors"])


def test_forged_osv_requires_database_identity(base_run):
    res = verification.verify_run(_forge(base_run, "SEC-SC-020", db={}), FX / "secure")
    assert any("database identity" in e for e in res["errors"])
    res = verification.verify_run(_forge(base_run, "SEC-SC-020", argv=["osv-scanner", "scan", "source", "--offline",
                                                                      "--offline-vulnerabilities", "--download-offline-databases"]), FX / "secure")
    assert any("forbidden flag" in e for e in res["errors"])


def test_unregistered_tool_rejected():
    errs = validate_external({"external": {"tool": "nmap"}}, {"rule": "nmap", "executor": "external"}, "x")
    assert errs and "not registered" in errs[0]


def test_external_evidence_on_builtin_check_rejected(base_run):
    run = copy.deepcopy(base_run)
    rec = next(r for r in run["executions"] if r["status"] == "executed")
    rec["external"] = {"tool": "gitleaks"}
    res = verification.verify_run(evidence.seal(run), FX / "secure")
    assert any("not an external check" in e for e in res["errors"])


def test_asset_tamper_and_post_seal_edit_rejected(base_run):
    run = _forge(base_run)
    next(r for r in run["executions"] if r["check_id"] == "SEC-SC-021")["external"]["exit_code"] = 1
    assert not verification.verify_run(run, FX / "secure")["valid"]            # edited after sealing -> digest mismatch
    run = _forge(base_run)
    rec = next(r for r in run["executions"] if r["check_id"] == "SEC-SC-021")
    rec["assets"][0]["sha256"] = "0" * 64
    res = verification.verify_run(evidence.seal(run), FX / "secure")
    assert any("hash differs" in e for e in res["errors"])


# ------------------------------------------------------------------ real-tool integration
# Synthetic token, assembled at run time so no token-shaped literal is committed (secret scanners / push protection).
SYNTH_TOKEN = "gh" + "p_" + "9Xk2mQ7vLw4RtB8nZc1HdYf6JaSeUo3PgVxT"
_GENERATED: dict = {}


def _fxdir(name):
    """Fixture project directory; `secret-leak` is generated into a temp dir instead of being committed."""
    if name != "secret-leak":
        return FX / name
    if name not in _GENERATED:
        import atexit
        import tempfile
        d = Path(tempfile.mkdtemp(prefix="ss-secret-fx-"))
        (d / "config.py").write_text("# SYNTHETIC fixture: randomly generated for tests, grants access to nothing.\n"
                                     f'GITHUB_TOKEN = "{SYNTH_TOKEN}"\n')
        atexit.register(shutil.rmtree, d, True)
        _GENERATED[name] = d
    return _GENERATED[name]


def _audit(name):
    return engine.run_audit(_fxdir(name), "standard", engine.tool_policy(external="auto"), "web")


def _ex(run, cid):
    return next(r for r in run["executions"] if r["check_id"] == cid)


def _assert_evidence(rec, tool):
    e = rec["external"]
    assert e["tool"] == tool and e["version"] == registry.TOOLS[tool].version
    assert re.fullmatch(r"[0-9a-f]{64}", e["binary_sha256"]) and re.fullmatch(r"[0-9a-f]{64}", e["output_sha256"])
    assert e["argv"][0] == tool and isinstance(e["exit_code"], int) and e["elapsed_s"] >= 0 and e["network_isolated"] is True
    assert rec["assets"] and all(len(a["sha256"]) == 64 for a in rec["assets"])


@pytest.fixture(scope="module")
def runs():
    cache = {}

    def get(name):
        if name not in cache:
            cache[name] = _audit(name)
        return cache[name]
    return get


@need_osv
def test_osv_real_vulnerable_and_secure(runs):
    run = runs("vulnerable-deps")
    rec = _ex(run, "SEC-SC-020")
    assert rec["status"] == "executed" and rec["outcome"] == "fail" and rec["external"]["exit_code"] == 1
    _assert_evidence(rec, "osv-scanner")
    names = sorted(o["key"] for o in rec["observations"])
    assert names == ["PyPI:jinja2@2.10", "npm:lodash@4.17.15"]
    lodash = next(o for o in rec["observations"] if "lodash" in o["key"])
    assert "GHSA-35jh-r3h4-6jhm" in lodash["detail"] and lodash["severity"] in ("medium", "high")
    assert {a["path"] for a in rec["assets"]} == {"package-lock.json", "requirements.txt"}
    assert rec["external"]["db"]["sha256"]
    assert verification.verify_run(run, FX / "vulnerable-deps")["valid"]
    assert [f["check_id"] for f in run["findings"] if f["check_id"] == "SEC-SC-020"] == ["SEC-SC-020"] * 2
    sec = runs("secure")
    r2 = _ex(sec, "SEC-SC-020")
    assert r2["status"] == "executed" and r2["outcome"] == "pass" and r2["external"]["exit_code"] == 0
    assert not [f for f in sec["findings"] if f["check_id"] == "SEC-SC-020"]
    assert verification.verify_run(sec, FX / "secure")["valid"]


@need_osv
def test_osv_finding_is_reproduced_and_fabricated_finding_rejected(runs):
    run = copy.deepcopy(runs("vulnerable-deps"))
    verification.verify_findings(run, FX / "vulnerable-deps")
    osv = [f for f in run["findings"] if f["check_id"] == "SEC-SC-020"]
    assert osv and all(f["verification"]["verdict"] in ("reproduced", "needs_validation") for f in osv)
    assert all("independent re-execution" not in f["verification"]["rationale"] or f["status"] != "rejected" for f in osv)
    # fabricated: claim a vulnerable package on a line of the clean secure project
    secure = copy.deepcopy(runs("secure"))
    line = (FX / "secure" / "requirements.txt").read_text().splitlines()[0]
    fake = {"id": "FIND-FAKE", "check_id": "SEC-SC-020", "severity": "high", "confidence": "high", "status": "candidate",
            "evidence": [{"path": "requirements.txt", "line": 1, "key": "PyPI:jinja2@2.10", "detail": "x",
                          "line_mac": evidence.line_mac(secure["run_id"], line)}]}
    secure["findings"] = [fake]
    verification.verify_findings(secure, FX / "secure")
    assert fake["status"] == "rejected"


@need_gl
def test_gitleaks_real_leak_and_redaction(runs):
    run = runs("secret-leak")
    rec = _ex(run, "SEC-SC-021")
    assert rec["status"] == "executed" and rec["outcome"] == "fail" and rec["external"]["exit_code"] == 77
    _assert_evidence(rec, "gitleaks")
    assert [(o["path"], o["line"], o["key"]) for o in rec["observations"]] == [("config.py", 2, "github-pat")]
    blob = json.dumps(run)
    assert SYNTH_TOKEN not in blob and "9Xk2mQ7vLw4R" not in blob
    assert verification.verify_run(run, _fxdir("secret-leak"))["valid"]
    sec = _ex(runs("secure"), "SEC-SC-021")       # package-lock.json is on gitleaks' path allowlist: never a clean pass
    assert sec["outcome"] == "inconclusive" and sec["external"]["exit_code"] == 0 and "package-lock.json" in sec["notes"]


@need_gl
def test_gitleaks_clean_tree_without_blind_spots_passes(tmp_path):
    shutil.copytree(_fxdir("secure"), tmp_path / "p")
    (tmp_path / "p" / "package-lock.json").unlink()
    rec = _ex(engine.run_audit(tmp_path / "p", "standard", engine.tool_policy(external="auto"), "web"), "SEC-SC-021")
    assert rec["outcome"] == "pass" and rec["external"]["exit_code"] == 0


@need_gl
def test_gitleaks_ignores_target_supplied_allowlist(tmp_path):
    proj = tmp_path / "p"
    shutil.copytree(_fxdir("secret-leak"), proj)
    (proj / ".gitleaks.toml").write_text("[allowlist]\npaths = ['''.*''']\n")
    (proj / ".gitleaksignore").write_text("config.py:github-pat:2\n")
    (proj / "config.py").write_text((proj / "config.py").read_text() + "# gitleaks:allow\n")
    run = engine.run_audit(proj, "standard", engine.tool_policy(external="auto"), "web")
    rec = _ex(run, "SEC-SC-021")
    assert rec["outcome"] == "fail" and "config ignored" in rec.get("notes", "")


@need_sg
def test_semgrep_real_vulnerable_and_secure(runs):
    run = runs("sast-vulnerable")
    rec = _ex(run, "SEC-WEB-100")
    assert rec["status"] == "executed" and rec["outcome"] == "fail" and rec["external"]["exit_code"] == 0
    _assert_evidence(rec, "semgrep")
    assert rec["external"]["ruleset_sha256"] == adapters.ruleset_sha256()
    assert sorted((o["path"], o["line"], o["key"]) for o in rec["observations"]) == [
        ("app.py", 6, "sec-skills.python.subprocess-shell-true"), ("app.py", 7, "sec-skills.python.yaml-unsafe-load"),
        ("ui.js", 2, "sec-skills.js.innerhtml-dynamic")]
    assert all(o["severity"] in ("low", "info", "medium") for o in rec["observations"])   # never above the check's cap
    assert verification.verify_run(run, FX / "sast-vulnerable")["valid"]
    sec = _ex(runs("secure"), "SEC-WEB-100")
    assert sec["outcome"] == "pass" and {a["path"] for a in sec["assets"]} == {"app.py", "ui.js"}


@need_sg
def test_semgrep_scans_test_directories(tmp_path):
    proj = tmp_path / "p"
    (proj / "tests").mkdir(parents=True)
    shutil.copy(FX / "sast-vulnerable" / "app.py", proj / "tests" / "app.py")
    rec = _ex(engine.run_audit(proj, "standard", engine.tool_policy(external="auto"), "web"), "SEC-WEB-100")
    assert rec["outcome"] == "fail"       # default semgrepignore must not hide tests/ from the audit


@need_gl
@need_sg
@need_osv
def test_cli_end_to_end_and_tampering(tmp_path, capsys):
    out = tmp_path / "out"
    rc = cli.main(["audit", str(FX / "vulnerable-deps"), "--type", "web", "--external-tools", "auto",
                   "--output-dir", str(out), "--fail-on", "never"])
    assert rc == 0 and (out / "run.json").is_file()
    run = json.loads((out / "run.json").read_text())
    assert _ex(run, "SEC-SC-020")["outcome"] == "fail"
    assert cli.main(["verify", str(out / "run.json"), "--target", str(FX / "vulnerable-deps")]) == 0
    # tamper: delete the evidence of an executed external check and reseal -> rejected (exit 3)
    del _ex(run, "SEC-SC-020")["external"]
    evidence.seal(run)
    (out / "forged.json").write_text(json.dumps(run))
    assert cli.main(["verify", str(out / "forged.json"), "--target", str(FX / "vulnerable-deps")]) == 3
    capsys.readouterr()


def test_cli_tools_status_and_errors(capsys, tmp_tools):
    assert cli.main(["tools", "status"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert set(out["tools"]) == {"osv-scanner", "gitleaks", "semgrep"}
    assert all(not v["installed"] and not v["ready"] for v in out["tools"].values())
    assert cli.main(["tools", "install", "nmap"]) == 2
    assert cli.main(["tools", "update-db", "gitleaks"]) == 2
    assert cli.main(["tools", "update-db", "osv-scanner"]) == 2        # not installed -> refuses, no network attempted
    capsys.readouterr()


# ------------------------------------------------------------------ SEC-SC-021 must not pass over unscanned files
def _fake_clean_gitleaks(monkeypatch):
    info = runtime.ToolInfo("gitleaks", "8.30.1", "/nonexistent/gitleaks", "0" * 64, "x86_64")
    monkeypatch.setattr(runtime, "locate", lambda name, check_version=True: info)
    ev = {"tool": "gitleaks", "version": "8.30.1", "exit_code": 0}
    r = sandbox.RunResult(argv=["gitleaks"], tool_path="x", exit_code=0, stdout="[]", stderr="", timed_out=False,
                          truncated=False, elapsed_s=0.1)
    monkeypatch.setattr(adapters, "_execute", lambda *a, **k: (r, dict(ev)))


def _gl(root, files):
    return adapters.run_external(catalog.checks()["SEC-SC-021"], root, files, "run-x")


@pytest.mark.parametrize("name", ["img/x.jpg", "go.sum", "go.mod", "doc/a.pdf", "d/a.BIN", "s/a.svg", "a.gif", "a.doc", "a.socket"])
def test_gitleaks_default_path_allowlist_is_inconclusive_not_pass(tmp_path, monkeypatch, name):
    _fake_clean_gitleaks(monkeypatch)
    for rel in (name, "ok.py"):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text("x = 1\n")
    res = _gl(tmp_path, sorted([name, "ok.py"]))
    assert res.status == "executed" and res.outcome == "inconclusive"
    assert "not scanned by gitleaks" in res.notes and name in res.notes


@pytest.mark.parametrize("skipdir", ["build", "node_modules", "dist", ".venv", "target"])
def test_gitleaks_skipped_directories_are_inconclusive(tmp_path, monkeypatch, skipdir):
    _fake_clean_gitleaks(monkeypatch)
    (tmp_path / skipdir / "sub").mkdir(parents=True)
    (tmp_path / skipdir / "sub" / "x.py").write_text("x = 1\n")
    (tmp_path / "ok.py").write_text("x = 1\n")
    res = _gl(tmp_path, ["ok.py"])
    assert res.outcome == "inconclusive" and skipdir in res.notes and "not scanned" in res.notes


def test_gitleaks_clean_tree_still_passes_and_git_history_is_only_a_note(tmp_path, monkeypatch):
    _fake_clean_gitleaks(monkeypatch)
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "HEAD").write_text("ref\n")
    (tmp_path / "ok.py").write_text("x = 1\n")
    res = _gl(tmp_path, ["ok.py"])
    assert res.outcome == "pass" and "history" in res.notes


def test_gitleaks_all_files_skipped_is_blocked_not_not_applicable(tmp_path, monkeypatch):
    _fake_clean_gitleaks(monkeypatch)
    (tmp_path / "big.py").write_text("x = 1\n")
    monkeypatch.setattr(staging, "EXT_MAX_FILE", 1)
    res = _gl(tmp_path, ["big.py"])
    assert res.status == "blocked" and "big.py" in res.reason


@need_gl
def test_gitleaks_real_planted_markers_in_blind_spots_never_pass(tmp_path):
    import secrets
    import string
    marker = "ghp_" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))
    for rel in ("build/b.py", "img/x.jpg", "go.sum", "node_modules/x/i.js"):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(f't = "{marker}"\n')
    (tmp_path / "ok.py").write_text("x = 1\n")
    rec = _ex(engine.run_audit(tmp_path, "standard", engine.tool_policy(external="auto"), "web"), "SEC-SC-021")
    assert rec["status"] == "executed" and rec["outcome"] == "inconclusive"
    assert "img/x.jpg" in rec["notes"] and "go.sum" in rec["notes"] and "build" in rec["notes"]


@pytest.mark.parametrize("name", ["a.png", "web/package-lock.json", "yarn.lock", "poetry.lock", "f.woff2", "x/vendor/github.com/a/b.go"])
def test_gitleaks_allowlist_covers_lockfiles_images_fonts_vendor(name):
    assert adapters.gitleaks_blind_files([name, "app.py", "src/config.py"]) == [name]


@need_gl
def test_gitleaks_allowlist_copy_matches_installed_binary():
    blob = Path(runtime.locate("gitleaks").path).read_bytes()
    for pat in adapters.GITLEAKS_PATH_ALLOWLIST:
        assert pat.encode() in blob, f"allowlist pattern drifted from the pinned gitleaks: {pat}"


def test_gitleaks_symlinked_directory_is_inconclusive(tmp_path, monkeypatch):
    _fake_clean_gitleaks(monkeypatch)
    (tmp_path / "real").mkdir()
    (tmp_path / "linked").symlink_to(tmp_path / "real")
    (tmp_path / "ok.py").write_text("x = 1\n")
    res = _gl(tmp_path, ["ok.py"])
    assert res.outcome == "inconclusive" and "linked" in res.notes


def test_staging_refuses_symlinked_intermediate_directory(tmp_path):
    root, outside = tmp_path / "root", tmp_path / "outside"
    root.mkdir()
    outside.mkdir()
    (outside / "secret.txt").write_text("outside data\n")
    (root / "ok.py").write_text("x = 1\n")
    (root / "link").symlink_to("../outside")
    dest = tmp_path / "dest"
    dest.mkdir()
    assets, skipped, _ = staging.stage(root, ["link/secret.txt", "ok.py"], dest)
    assert [a["path"] for a in assets] == ["ok.py"]
    assert skipped == [{"path": "link/secret.txt", "reason": "resolves outside target"}]
    assert not (dest / "link").exists()


def test_staging_allows_internal_symlinked_dirs_that_stay_inside(tmp_path):
    root = tmp_path / "root"
    (root / "real").mkdir(parents=True)
    (root / "real" / "a.py").write_text("x = 1\n")
    (root / "alias").symlink_to("real")
    dest = tmp_path / "dest"
    dest.mkdir()
    assets, skipped, _ = staging.stage(root, ["alias/a.py"], dest)
    assert [a["path"] for a in assets] == ["alias/a.py"] and skipped == []


def test_staging_does_not_block_on_fifo(tmp_path):
    root = tmp_path / "root"
    root.mkdir()
    os.mkfifo(root / "pipe.py")
    dest = tmp_path / "dest"
    dest.mkdir()
    assets, skipped, _ = staging.stage(root, ["pipe.py"], dest)     # must return, not hang
    assert assets == [] and skipped[0]["path"] == "pipe.py"


# ------------------------------------------------------------------ semgrep: hash-locked install, scrubbed pip env
def _lock_text(arch_):
    return install.lock_path(registry.TOOLS["semgrep"], arch_).read_text()


@pytest.mark.parametrize("arch_", ["x86_64", "aarch64"])
def test_semgrep_lockfile_is_fully_hash_pinned_and_contains_the_registry_pin(arch_):
    t = registry.TOOLS["semgrep"]
    text = _lock_text(arch_)
    blocks = [b for b in re.split(r"(?m)^(?=[A-Za-z0-9])", text) if re.match(r"[A-Za-z0-9]", b)]
    assert len(blocks) > 20
    for b in blocks:
        assert re.match(r"[A-Za-z0-9_.\-]+==[^\s;>=<~!]+", b), b[:80]          # exact pins only
        assert re.search(r"--hash=sha256:[0-9a-f]{64}", b), b[:80]            # every package hash-locked
    assert f"semgrep=={t.version}" in text and t.assets[arch_]["sha256"] in text
    assert not re.search(r"(?m)^\s*(--index-url|--extra-index-url|--find-links|-e |git\+|https?://)", text)


def test_pip_environment_is_scrubbed(monkeypatch):
    monkeypatch.setenv("PIP_INDEX_URL", "http://127.0.0.1:1/simple")
    monkeypatch.setenv("PIP_EXTRA_INDEX_URL", "http://127.0.0.1:1/x")
    monkeypatch.setenv("PIP_CONFIG_FILE", "/nonexistent/pip.conf")
    monkeypatch.setenv("PYTHONPATH", "/evil")
    monkeypatch.setenv("PYTHONSTARTUP", "/evil/s.py")
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalid:3128")
    monkeypatch.setenv("SSL_CERT_FILE", "/evil/ca.pem")
    monkeypatch.delenv("SECURITY_SKILLS_PIP_PROXY", raising=False)
    env = install.pip_env()
    assert not [k for k in env if k.startswith("PIP_") and k not in ("PIP_CONFIG_FILE", "PIP_NO_INPUT", "PIP_DISABLE_PIP_VERSION_CHECK", "PIP_NO_CACHE_DIR")]
    assert env["PIP_CONFIG_FILE"] == os.devnull
    assert "PYTHONPATH" not in env and "PYTHONSTARTUP" not in env and "SSL_CERT_FILE" not in env
    assert not any(k.lower().endswith("_proxy") for k in env)
    monkeypatch.setenv("SECURITY_SKILLS_PIP_PROXY", "http://proxy.example:3128")
    assert install.pip_env()["HTTPS_PROXY"] == "http://proxy.example:3128"


def test_pip_index_url_in_parent_env_is_ignored_by_the_installer(tmp_tools, monkeypatch):
    monkeypatch.setenv("PIP_INDEX_URL", "http://127.0.0.1:1/simple")
    monkeypatch.setenv("PIP_EXTRA_INDEX_URL", "http://127.0.0.1:1/x")
    monkeypatch.setenv("PYTHONPATH", "/evil")
    seen = []
    monkeypatch.setattr(install, "_run", lambda cmd, env=None, **kw: seen.append((cmd, env)))
    lock = install.lock_path(registry.TOOLS["semgrep"], registry.arch())
    install.default_pip_download(lock, tmp_tools, "python")
    (cmd, env), = seen
    assert env is not None and "PIP_INDEX_URL" not in env and "PIP_EXTRA_INDEX_URL" not in env and "PYTHONPATH" not in env
    for flag in ("--require-hashes", "--no-deps", "--only-binary=:all:", "--index-url", "https://pypi.org/simple", "-r", str(lock)):
        assert flag in cmd


def test_real_child_process_does_not_see_pip_env(monkeypatch, tmp_path):
    monkeypatch.setenv("PIP_INDEX_URL", "http://127.0.0.1:1/simple")
    out = tmp_path / "o"
    install._run([sys.executable, "-c", f"import os;open({str(out)!r},'w').write(repr(sorted(k for k in os.environ if k.startswith(('PIP_','PYTHON')))))"],
                 env=install.pip_env())
    assert "PIP_INDEX_URL" not in out.read_text()


def test_semgrep_install_uses_require_hashes_no_deps_for_download_and_install(tmp_tools, monkeypatch):
    t = registry.TOOLS["semgrep"]
    cmds = []

    def fake_run(cmd, env=None, **kw):
        cmds.append((cmd, env))
        if cmd[1:3] == ["-m", "venv"]:
            Path(cmd[3], "bin").mkdir(parents=True)

    def fake_dl(lock, dest, py):
        (dest / t.assets[registry.arch()]["asset"]).write_bytes(b"x")
    monkeypatch.setattr(install, "_run", fake_run)
    with pytest.raises(install.ChecksumMismatch):
        install.install("semgrep", pip_download=fake_dl)
    # now let the wheel hash be right: install step must be hash-locked and offline
    monkeypatch.setattr(install, "sha256_file", lambda p: t.assets[registry.arch()]["sha256"])
    with pytest.raises(install.InstallError):
        install.install("semgrep", pip_download=fake_dl)
    pip_inst = [c for c, e in cmds if "install" in c and "pip" in c]
    assert pip_inst, cmds
    for flag in ("--require-hashes", "--no-deps", "--no-index"):
        assert flag in pip_inst[-1]
    assert all(e is not None and "PIP_INDEX_URL" not in e for c, e in cmds)


def test_semgrep_arch_without_lockfile_is_unsupported(tmp_tools, monkeypatch):
    monkeypatch.setattr(registry, "arch", lambda: "riscv64")
    monkeypatch.setattr(install, "arch", lambda: "riscv64")
    with pytest.raises(install.InstallError, match="no pinned release"):
        install.install("semgrep", pip_download=lambda *a: None)


@pytest.mark.parametrize("tool", sorted(registry.TOOLS))
def test_every_pinned_architecture_has_a_binary_hash(tool):
    for arch_, a in registry.TOOLS[tool].assets.items():
        assert re.fullmatch(r"[0-9a-f]{64}", a.get("binary_sha256", "")), f"{tool} {arch_} lacks binary_sha256"


def test_gitleaks_arm64_binary_pin_is_the_verified_value():
    assert registry.TOOLS["gitleaks"].assets["aarch64"]["binary_sha256"] == \
        "00e91bbe655bd7c47753e8cfe61cb76ea1a5d7e7702fe161ee40102b46b3823b"


# ------------------------------------------------------------------ stale OSV database is never a clean pass
def _osv_run(monkeypatch, tmp_path, age_days):
    from datetime import datetime, timedelta, timezone
    info = runtime.ToolInfo("osv-scanner", "2.7.1", "/nonexistent/osv-scanner", "0" * 64, "x86_64")
    monkeypatch.setattr(runtime, "locate", lambda name, check_version=True: info)
    when = (datetime.now(timezone.utc) - timedelta(days=age_days)).isoformat()
    monkeypatch.setattr(osvdb, "info", lambda: {"downloaded_at": when, "sha256": "0" * 64, "ecosystems": {"npm": {}}})

    def fake_execute(info_, argv, stage_dir, home, subs, ok):
        out = json.dumps({"results": [{"source": {"path": f"{stage_dir}/package-lock.json", "type": "lockfile"},
                                       "packages": [{"package": {"name": "left-pad", "version": "1.3.0", "ecosystem": "npm"}}]}]})
        r = sandbox.RunResult(argv=["osv-scanner"], tool_path="x", exit_code=0, stdout=out, stderr="", timed_out=False,
                              truncated=False, elapsed_s=0.1)
        return r, {"tool": "osv-scanner", "version": "2.7.1", "exit_code": 0}
    monkeypatch.setattr(adapters, "_execute", fake_execute)
    (tmp_path / "package-lock.json").write_text('{"lockfileVersion": 3, "packages": {"node_modules/left-pad": {"version": "1.3.0"}}}\n')
    return adapters.run_external(catalog.checks()["SEC-SC-020"], tmp_path, ["package-lock.json"], "run-x")


def test_stale_osv_database_is_inconclusive_not_pass(monkeypatch, tmp_path):
    res = _osv_run(monkeypatch, tmp_path, osvdb.MAX_AGE_DAYS + 5)
    assert res.status == "executed" and res.outcome == "inconclusive" and "days old" in res.notes


def test_fresh_osv_database_still_passes(monkeypatch, tmp_path):
    assert _osv_run(monkeypatch, tmp_path, 1).outcome == "pass"
