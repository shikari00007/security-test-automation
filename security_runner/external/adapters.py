"""Executable adapters. Each one stages the files, runs the pinned tool offline in the sandbox and
turns the output into an ExternalResult carrying full execution evidence.

status semantics:  executed (+ outcome pass|fail|inconclusive) | blocked | not_applicable
A missing, tampered, failing or timed-out tool is `blocked`; an incomplete scan that found nothing is
`executed/inconclusive`. Nothing here can produce a `pass` without a completed, hash-recorded run.
"""
from __future__ import annotations

import fnmatch
import hashlib
import os
import re
import shutil
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

from .. import evidence, sandbox
from ..discovery import MAX_FILES as DISCOVERY_MAX_FILES, SKIP_DIRS as DISCOVERY_SKIP_DIRS
from ..paths import DATA_DIR
from . import db as osvdb
from . import parsers, runtime, staging
from .registry import TOOLS

RULESET = DATA_DIR / "semgrep" / "security-skills-rules.yml"
ENV_ALLOW_NO_ISOLATION = "SECURITY_SKILLS_ALLOW_NO_ISOLATION"
MAX_OUTPUT = 32 * 1024 * 1024
TIMEOUTS = {"osv-scanner": 300, "gitleaks": 300, "semgrep": 600}

OSV_FILES = ["package-lock.json", "yarn.lock", "requirements*.txt", "poetry.lock", "Pipfile.lock", "go.mod"]
OSV_ECOSYSTEM = [("package-lock.json", "npm"), ("yarn.lock", "npm"), ("requirements*.txt", "PyPI"),
                 ("poetry.lock", "PyPI"), ("Pipfile.lock", "PyPI"), ("go.mod", "Go"), ("go.sum", "Go")]
UNSUPPORTED_BY_PINNED_OSV = ["go.sum"]
SEMGREP_EXT = {".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".mjs", ".cjs"}


@dataclass
class ExternalResult:
    status: str                                   # executed | blocked | not_applicable
    reason: str = ""
    outcome: str | None = None
    assets: list = field(default_factory=list)
    observations: list = field(default_factory=list)
    external: dict | None = None
    notes: str = ""


def _blocked(reason: str, external: dict | None = None) -> ExternalResult:
    return ExternalResult("blocked", reason=reason, external=external)


def _isolation_ok() -> tuple[bool, str]:
    if runtime.can_isolate_network():
        return True, ""
    if os.environ.get(ENV_ALLOW_NO_ISOLATION) == "1":
        return True, ""
    return False, ("cannot guarantee network isolation (unshare -rn unavailable); refusing to run an external tool "
                   f"(set {ENV_ALLOW_NO_ISOLATION}=1 to accept the risk)")


def _redact_argv(argv: list[str], exe: str, name: str, subs: dict[str, str]) -> list[str]:
    out = []
    for i, a in enumerate(argv):
        if i == 0:
            out.append(name)
            continue
        for k, v in subs.items():
            a = a.replace(k, v)
        out.append(evidence.redact(a, limit=300))
    return out


def _execute(info, argv_tail: list[str], stage_dir: Path, home: str, subs: dict[str, str], ok_codes: set[int]):
    ok, why = _isolation_ok()
    if not ok:
        return None, _blocked(why)
    isolated = runtime.can_isolate_network()
    try:
        r = sandbox.safe_run([info.path, *argv_tail], allowed={info.name}, allowed_paths={info.path},
                             cwd=str(stage_dir), timeout=TIMEOUTS[info.name], max_output=MAX_OUTPUT,
                             mem_mb=runtime.TOOL_MEM_MB, fsize_mb=256, extra_env=runtime.tool_env(info.name, home),
                             no_network=isolated, nproc=None)
    except sandbox.SandboxError as e:
        return None, _blocked(f"sandbox refused to run {info.name}: {e}")
    out_bytes = r.stdout.encode("utf-8")
    ev = {"tool": info.name, "version": info.version, "arch": info.arch, "binary_sha256": info.binary_sha256,
          "argv": _redact_argv(r.argv, info.path, info.name, subs), "exit_code": r.exit_code,
          "elapsed_s": r.elapsed_s, "timed_out": r.timed_out, "output_sha256": evidence.sha256_bytes(out_bytes),
          "output_bytes": len(out_bytes), "network_isolated": isolated, "truncated": r.truncated}
    if not isolated:
        ev["isolation_waived"] = True
    if info.entry_sha256:
        ev["entrypoint_sha256"] = info.entry_sha256
    if r.timed_out:
        return r, _blocked(f"{info.name} timed out after {TIMEOUTS[info.name]}s; no verdict", ev)
    if r.exit_code not in ok_codes:
        return r, _blocked(f"{info.name} failed with exit code {r.exit_code}: {evidence.redact(r.stderr[-200:])}", ev)
    if r.truncated:
        return r, _blocked(f"{info.name} output exceeded the {MAX_OUTPUT >> 20} MiB cap; no verdict", ev)
    return r, ev


def _lines_of(path: Path) -> list[str]:
    return path.read_bytes().decode("utf-8", "replace").splitlines()


def _find_line(lines: list[str], needle: str) -> int:
    n = needle.lower()
    for i, ln in enumerate(lines, 1):
        if n and n in ln.lower():
            return i
    return 1 if lines else 0


def _obs(stage_dir: Path, run_id: str, assets_by: dict, rel: str, line: int, detail: str, key: str, *,
         severity: str, snippet: str | None = None, tool_rule: str = "") -> dict | None:
    if rel not in assets_by:
        return None
    lines = _lines_of(stage_dir / rel)
    if not (0 < line <= len(lines)):
        line = 1 if lines else 0
    if line == 0:
        return None
    raw = lines[line - 1]
    return {"path": rel, "line": line, "detail": detail,
            "snippet": snippet if snippet is not None else evidence.redact(raw),
            "line_mac": evidence.line_mac(run_id, raw), "file_sha256": assets_by[rel], "key": key,
            "severity": severity, "tool_rule": tool_rule}


def _strip(p: str, stage_dir: Path) -> str:
    s = str(stage_dir)
    if p.startswith(s + "/"):
        p = p[len(s) + 1:]
    return p[2:] if p.startswith("./") else p


# --------------------------------------------------------------------------------------- osv-scanner
def run_osv(root: Path, files: list[str], run_id: str, check: dict) -> ExternalResult:
    cand = [f for f in files if any(fnmatch.fnmatch(f.rsplit("/", 1)[-1], g) for g in OSV_FILES)]
    unsupported = [f for f in files if f.rsplit("/", 1)[-1] in UNSUPPORTED_BY_PINNED_OSV]
    if not cand and not unsupported:
        return ExternalResult("not_applicable", reason="no applicable files for this check")
    if not cand:
        return _blocked(f"only lockfiles unsupported by osv-scanner {TOOLS['osv-scanner'].version} found: {sorted(unsupported)}")
    try:
        info = runtime.locate("osv-scanner")
    except runtime.ToolUnavailable as e:
        return _blocked(str(e))
    dbinfo = osvdb.info()
    if dbinfo is None:
        return _blocked(osvdb.status()[1] or "osv-scanner vulnerability database missing or modified; re-run tools update-db osv-scanner")
    need = {eco for f in cand for g, eco in OSV_ECOSYSTEM if fnmatch.fnmatch(f.rsplit("/", 1)[-1], g)}
    missing = sorted(need - set(dbinfo["ecosystems"]))
    if missing:
        return _blocked(f"no offline database for ecosystem(s) {missing}")
    work = Path(tempfile.mkdtemp(prefix="ss-osv-"))
    try:
        stage_dir, home = work / "src", work / "home"
        stage_dir.mkdir(), home.mkdir()
        assets, skipped, ignored = staging.stage(root, cand, stage_dir)
        if not assets:
            return _blocked("no lockfile could be staged: " + "; ".join(f"{s['path']} ({s['reason']})" for s in skipped))
        argv = ["scan", "source", "--offline", "--offline-vulnerabilities", "--no-resolve", "--all-packages",
                "--format", "json", "--verbosity", "error", "-r", str(stage_dir)]
        r, ev = _execute(info, argv, stage_dir, str(home), {str(stage_dir): "<stage>"}, {0, 1})
        if isinstance(ev, ExternalResult):
            return ev
        ev["db"] = {"downloaded_at": dbinfo["downloaded_at"], "sha256": dbinfo["sha256"],
                    "age_days": round(osvdb.age_days(dbinfo["downloaded_at"]), 1)}
        try:
            parsed = parsers.parse_osv(r.stdout)
        except parsers.ParseError as e:
            return _blocked(f"could not parse osv-scanner output: {e}", ev)
        sources = {_strip(s, stage_dir) for s in parsed["sources"]}
        by_all = {a["path"]: a for a in assets}
        scanned = sorted(s for s in sources if s in by_all)
        if r.exit_code == 1 and not parsed["packages"]:
            return _blocked("osv-scanner exit code 1 without parsable findings; treated as no verdict", ev)
        if not scanned:
            return _blocked("osv-scanner did not report examining any staged lockfile", ev)
        ex_assets = [by_all[s] for s in scanned]
        by = {a["path"]: a["sha256"] for a in ex_assets}
        obs = []
        for p in parsed["packages"]:
            rel = _strip(p["path"], stage_dir)
            lines = _lines_of(stage_dir / rel) if rel in by else []
            line = _find_line(lines, p["name"])
            shown = ", ".join(p["ids"][:6]) + (f" (+{len(p['ids']) - 6} more)" if len(p["ids"]) > 6 else "")
            sc = f", max CVSS {p['score']}" if p["score"] is not None else ""
            o = _obs(stage_dir, run_id, by, rel, line,
                     f"{p['ecosystem']} {p['name']}@{p['version']} matches {len(p['ids'])} OSV advisories{sc}: {shown}",
                     f"{p['ecosystem']}:{p['name']}@{p['version']}",
                     severity=parsers.cap_severity(p["severity"], check["severity"]), tool_rule="osv")
            if o:
                obs.append(o)
        notes = []
        unexamined = sorted(set(by_all) - set(scanned))
        if unexamined:
            notes.append("staged but not reported as scanned: " + ", ".join(unexamined))
        if unsupported:
            notes.append("unsupported by pinned osv-scanner: " + ", ".join(sorted(unsupported)))
        if skipped:
            notes.append("skipped: " + ", ".join(s["path"] for s in skipped))
        if ignored:
            notes.append("target-controlled config ignored: " + ", ".join(ignored))
        stale = ev["db"]["age_days"] > osvdb.MAX_AGE_DAYS
        if stale:
            notes.append(f"vulnerability database is {ev['db']['age_days']} days old; run tools update-db osv-scanner")
        incomplete = bool(unexamined or unsupported or skipped or stale)
        outcome = "fail" if obs else ("inconclusive" if incomplete else "pass")
        ev["skipped"] = [s["path"] for s in skipped]
        return ExternalResult("executed", outcome=outcome, assets=ex_assets, observations=obs, external=ev,
                              notes="; ".join(notes))
    finally:
        shutil.rmtree(work, ignore_errors=True)


# --------------------------------------------------------------------------------------- gitleaks
# gitleaks 8.30.1 default config, [allowlist].paths: files matching any of these are NEVER scanned, whatever
# they contain. Copied verbatim from the pinned binary; re-review whenever the gitleaks pin changes (a test
# checks every pattern is still present in the installed binary).
GITLEAKS_PATH_ALLOWLIST = (
    r"gitleaks\.toml",
    r"(?i)\.(?:bmp|gif|jpe?g|png|svg|tiff?)$",
    r"(?i)\.(?:eot|[ot]tf|woff2?)$",
    r"(?i)\.(?:docx?|xlsx?|pdf|bin|socket|vsidx|v2|suo|wsuo|.dll|pdb|exe|gltf)$",
    r"go\.(?:mod|sum|work(?:\.sum)?)$",
    r"(?:^|/)vendor/modules\.txt$",
    r"(?:^|/)vendor/(?:github\.com|golang\.org/x|google\.golang\.org|gopkg\.in|istio\.io|k8s\.io|sigs\.k8s\.io)(?:/.*)?$",
    r"(?:^|/)gradlew(?:\.bat)?$",
    r"(?:^|/)gradle\.lockfile$",
    r"(?:^|/)mvnw(?:\.cmd)?$",
    r"(?:^|/)\.mvn/wrapper/MavenWrapperDownloader\.java$",
    r"(?:^|/)node_modules(?:/.*)?$",
    r"(?:^|/)(?:deno\.lock|npm-shrinkwrap\.json|package-lock\.json|pnpm-lock\.yaml|yarn\.lock)$",
    r"(?:^|/)bower_components(?:/.*)?$",
    r"(?:^|/)(?:angular|bootstrap|jquery(?:-?ui)?|plotly|swagger-?ui)[a-zA-Z0-9.-]*(?:\.min)?\.js(?:\.map)?$",
    r"(?:^|/)javascript\.json$",
    r"(?:^|/)(?:Pipfile|poetry)\.lock$",
    r"(?i)(?:^|/)(?:v?env|virtualenv)/lib(?:64)?(?:/.*)?$",
    r"(?i)(?:^|/)(?:lib(?:64)?/python[23](?:\.\d{1,2})+|python/[23](?:\.\d{1,2})+/lib(?:64)?)(?:/.*)?$",
    r"(?i)(?:^|/)[a-z0-9_.]+-[0-9.]+\.dist-info(?:/.+)?$",
    r"(?:^|/)vendor/(?:bundle|ruby)(?:/.*?)?$",
    r"\.gem$",
    r"verification-metadata\.xml",
    r"Database.refactorlog",
    r"(?:^|/)\.git$",
)
_GL_BLIND = [re.compile(p) for p in GITLEAKS_PATH_ALLOWLIST]


def gitleaks_blind_files(paths: list[str]) -> list[str]:
    """Staged files gitleaks will silently skip because of its built-in path allowlist."""
    return sorted(p for p in paths if any(rx.search(p) for rx in _GL_BLIND))


def scope_gaps(root: Path) -> dict:
    """What discovery never hands to a tool: whole directories in SKIP_DIRS (other than VCS metadata),
    symlinked directories, the VCS history, and a truncated file list."""
    skipped_dirs, vcs, symlinks, count, truncated = [], False, [], 0, False
    for d, dirs, names in os.walk(root, followlinks=False):
        keep = []
        for x in sorted(dirs):
            p = Path(d) / x
            rel = p.relative_to(root).as_posix()
            if x == ".git":
                vcs = True
            elif p.is_symlink():
                symlinks.append(rel)
            elif x in DISCOVERY_SKIP_DIRS:
                if any(f for _, _, fs in os.walk(p) for f in fs):
                    skipped_dirs.append(rel)
            else:
                keep.append(x)
        dirs[:] = keep
        count += len(names)
        if count >= DISCOVERY_MAX_FILES:
            truncated = True
            break
    return {"skipped_dirs": skipped_dirs, "vcs_history": vcs, "symlinked_dirs": symlinks, "truncated": truncated}


def run_gitleaks(root: Path, files: list[str], run_id: str, check: dict) -> ExternalResult:
    if not files:
        return ExternalResult("not_applicable", reason="no applicable files for this check")
    try:
        info = runtime.locate("gitleaks")
    except runtime.ToolUnavailable as e:
        return _blocked(str(e))
    work = Path(tempfile.mkdtemp(prefix="ss-gl-"))
    try:
        stage_dir, home = work / "src", work / "home"
        stage_dir.mkdir(), home.mkdir()
        assets, skipped, ignored = staging.stage(root, files, stage_dir)
        if not assets:
            if skipped:
                return _blocked("no file could be staged for gitleaks: " + "; ".join(
                    f"{s['path']} ({s['reason']})" for s in skipped[:10]))
            return ExternalResult("not_applicable", reason="no applicable files for this check")
        argv = ["dir", ".", "--no-banner", "--no-color", "--redact", "--ignore-gitleaks-allow",
                "--report-format", "json", "--report-path", "-", "--exit-code", "77", "--log-level", "error",
                "--max-target-megabytes", str(staging.EXT_MAX_FILE >> 20)]
        r, ev = _execute(info, argv, stage_dir, str(home), {str(stage_dir): "<stage>"}, {0, 77})
        if isinstance(ev, ExternalResult):
            return ev
        try:
            leaks = parsers.parse_gitleaks(r.stdout)
        except parsers.ParseError as e:
            return _blocked(f"could not parse gitleaks output: {e}", ev)
        if (r.exit_code == 77) != bool(leaks):
            return _blocked(f"gitleaks exit code {r.exit_code} disagrees with its report ({len(leaks)} leaks); no verdict", ev)
        by = {a["path"]: a["sha256"] for a in assets}
        obs = []
        for lk in leaks:
            rel = _strip(lk["path"], stage_dir)
            o = _obs(stage_dir, run_id, by, rel, lk["line"],
                     f"possible hard-coded secret matched gitleaks rule '{lk['rule']}' (value intentionally not recorded)",
                     lk["rule"], severity=parsers.cap_severity("high", check["severity"]),
                     snippet=f"[secret redacted: gitleaks rule {lk['rule']}]", tool_rule=lk["rule"])
            if o is None:
                return _blocked(f"gitleaks reported a location outside the staged files: {rel!r}", ev)
            obs.append(o)
        notes = []
        if skipped:
            notes.append("skipped (not scanned): " + ", ".join(s["path"] for s in skipped[:20]))
        if ignored:
            notes.append("target-controlled config ignored: " + ", ".join(ignored))
        ev["skipped"] = [s["path"] for s in skipped]
        blind = gitleaks_blind_files([a["path"] for a in assets])
        gaps = scope_gaps(root)
        if blind:
            notes.append("not scanned by gitleaks (its built-in path allowlist): " + ", ".join(blind[:20])
                         + (f" (+{len(blind) - 20} more)" if len(blind) > 20 else ""))
        if gaps["skipped_dirs"]:
            notes.append("not scanned (directories excluded by discovery): " + ", ".join(gaps["skipped_dirs"][:20]))
        if gaps["symlinked_dirs"]:
            notes.append("not scanned (symlinked directories): " + ", ".join(gaps["symlinked_dirs"][:20]))
        if gaps["truncated"]:
            notes.append(f"not scanned (file list truncated at {DISCOVERY_MAX_FILES} files)")
        if gaps["vcs_history"]:
            notes.append("VCS history (.git) is not scanned; only the working tree files are")
        ev["not_scanned"] = {"gitleaks_allowlisted": blind[:200], "excluded_dirs": gaps["skipped_dirs"][:200]}
        incomplete = bool(skipped or blind or gaps["skipped_dirs"] or gaps["symlinked_dirs"] or gaps["truncated"])
        outcome = "fail" if obs else ("inconclusive" if incomplete else "pass")
        return ExternalResult("executed", outcome=outcome, assets=assets, observations=obs, external=ev,
                              notes="; ".join(notes))
    finally:
        shutil.rmtree(work, ignore_errors=True)


# --------------------------------------------------------------------------------------- semgrep
def ruleset_sha256() -> str:
    return hashlib.sha256(RULESET.read_bytes()).hexdigest()


def run_semgrep(root: Path, files: list[str], run_id: str, check: dict) -> ExternalResult:
    cand = [f for f in files if os.path.splitext(f)[1].lower() in SEMGREP_EXT]
    if not cand:
        return ExternalResult("not_applicable", reason="no applicable files for this check")
    if not RULESET.is_file():
        return _blocked("bundled semgrep ruleset is missing from this installation")
    try:
        info = runtime.locate("semgrep")
    except runtime.ToolUnavailable as e:
        return _blocked(str(e))
    work = Path(tempfile.mkdtemp(prefix="ss-sg-"))
    try:
        stage_dir, home, rules = work / "src", work / "home", work / "rules"
        for d in (stage_dir, home, rules):
            d.mkdir()
        rule_copy = rules / RULESET.name
        shutil.copyfile(RULESET, rule_copy)       # local file only; never a registry/URL config
        assets, skipped, ignored = staging.stage(root, cand, stage_dir)
        if not assets:
            return _blocked("no source file could be staged: " + "; ".join(f"{s['path']} ({s['reason']})" for s in skipped))
        (stage_dir / ".semgrepignore").write_text("# intentionally empty: scan everything that was staged\n")
        argv = ["scan", "--config", str(rule_copy), "--metrics=off", "--disable-version-check", "--json", "--quiet",
                "--disable-nosem", "--no-git-ignore", "--timeout", "30", "--max-target-bytes", str(staging.EXT_MAX_FILE),
                "."]
        r, ev = _execute(info, argv, stage_dir, str(home), {str(rule_copy): "<rules>", str(stage_dir): "<stage>"}, {0})
        if isinstance(ev, ExternalResult):
            return ev
        ev["ruleset_sha256"] = ruleset_sha256()
        try:
            parsed = parsers.parse_semgrep(r.stdout)
        except parsers.ParseError as e:
            return _blocked(f"could not parse semgrep output: {e}", ev)
        by_all = {a["path"]: a for a in assets}
        scanned = sorted({_strip(s, stage_dir) for s in parsed["scanned"]} & set(by_all))
        if not scanned:
            return _blocked("semgrep did not report scanning any staged file", ev)
        ex_assets = [by_all[s] for s in scanned]
        by = {a["path"]: a["sha256"] for a in ex_assets}
        obs = []
        for f in parsed["results"]:
            rel = _strip(f["path"], stage_dir)
            o = _obs(stage_dir, run_id, by, rel, f["line"], f"{f['rule']}: {f['message']}", f["rule"],
                     severity=parsers.cap_severity(f["severity"], check["severity"]), tool_rule=f["rule"])
            if o is None:
                return _blocked(f"semgrep reported a location outside the scanned files: {rel!r}", ev)
            obs.append(o)
        notes, unscanned = [], sorted(set(by_all) - set(scanned))
        if parsed["errors"]:
            notes.append(f"semgrep reported {len(parsed['errors'])} error(s): " + "; ".join(parsed["errors"][:5]))
        if unscanned:
            notes.append("not scanned by semgrep: " + ", ".join(unscanned[:20]))
        if skipped:
            notes.append("skipped: " + ", ".join(s["path"] for s in skipped[:20]))
        incomplete = bool(parsed["errors"] or unscanned or skipped)
        ev["skipped"] = [s["path"] for s in skipped] + unscanned
        outcome = "fail" if obs else ("inconclusive" if incomplete else "pass")
        return ExternalResult("executed", outcome=outcome, assets=ex_assets, observations=obs, external=ev,
                              notes="; ".join(notes))
    finally:
        shutil.rmtree(work, ignore_errors=True)


ADAPTERS = {"osv-scanner": run_osv, "gitleaks": run_gitleaks, "semgrep": run_semgrep}


def run_external(check: dict, root: Path, files: list[str], run_id: str) -> ExternalResult:
    """Execute the external tool behind ``check``. Applicability is decided from the check's file globs."""
    fn = ADAPTERS.get(check.get("rule"))
    if fn is None:
        return _blocked(f"no adapter registered for external tool {check.get('rule')!r}")
    globs = check.get("applies_to", {}).get("file_globs") or ["*"]
    sel = [f for f in files if any(fnmatch.fnmatch(f.rsplit("/", 1)[-1] if "/" not in g else f, g) for g in globs)]
    try:
        return fn(root, sel, run_id, check)
    except Exception as e:  # noqa: BLE001  a crashing adapter is blocked work, never a pass
        return _blocked(f"adapter_error: {type(e).__name__}: {str(e)[:200]}")
