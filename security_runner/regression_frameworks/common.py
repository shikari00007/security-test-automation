"""Shared pieces: finding -> spec, loopback guard, tool discovery, app lifecycle, subprocess runner."""
from __future__ import annotations

import importlib
import os
import resource
import re
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path



def _net(name: str):
    """Network-capable stdlib modules are loaded lazily so importing the static CLI stays network-free."""
    return importlib.import_module(name)


def _is_loopback(host: str) -> bool:
    return _net("security_runner.dynamic.guard")._is_loopback(host)

PATH_RE = re.compile(r"^/[A-Za-z0-9._~/\-]{0,200}$")
EVIL_ORIGIN = "https://evil.invalid"          # same inert marker the dynamic CORS check uses
DYNAMIC_KINDS = {"SEC-API-056": "headers", "SEC-API-053": "unauth", "SEC-API-054": "cors"}
STATIC_BROWSER_KINDS = {"SEC-WEB-001": "cookie", "SEC-WEB-002": "dom"}      # need an explicit page path
KIND_FRAMEWORKS = {
    "headers": {"schemathesis", "playwright", "junit"},
    "unauth": {"schemathesis", "playwright", "junit"},
    "cors": {"schemathesis", "playwright", "junit"},
    "cookie": {"playwright"},
    "dom": {"playwright"},
}


# Finding ids and free text end up inside generated source (docstrings, // comments, string literals): validate the id
# and reduce every other text field to a harmless one-liner. Applied once, in spec_from_finding / the legacy template.
FID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_UNSAFE_TEXT = set("\"\\`$" + "{}")


def one_line(s, n: int = 300) -> str:
    """Printable ASCII only; quotes, backslash, backtick, $, braces and every control/line separator become spaces."""
    s = "".join(c if (32 <= ord(c) < 127 and c not in _UNSAFE_TEXT) else " " for c in str(s))
    return " ".join(s.split())[:n]


def check_fid(fid) -> str:
    if not isinstance(fid, str) or not FID_RE.fullmatch(fid):
        raise UnsupportedFinding("unsafe finding id (must match " + FID_RE.pattern + ")")
    return fid


# Whole-URL loopback pattern used by the generated tests (full match; [0-9] on purpose, no Unicode digits).
_HOST = r"(?:localhost|127(?:\.[0-9]{1,3}){3}|\[::1\])"
LOOP_BASE_RE = rf"http://{_HOST}(?::[0-9]{{1,5}})?/?"
LOOP_SPEC_RE = rf"http://{_HOST}(?::[0-9]{{1,5}})?(?:/[A-Za-z0-9._~/-]*)?"

STATUS_RE = re.compile(r"REGR_STATUS=([0-9]{3})")
ASSERT_RE = re.compile(r"^\s*E\s+(?:[\w.]+\.)?AssertionError\b|AssertionFailedError", re.M)
SKIPPED_RE = re.compile(r"(?<![0-9])[1-9][0-9]* (?:tests )?skipped")      # pytest "1 skipped" / JUnit "[ 1 tests skipped ]"
UNREACHABLE_EXIT = 4


class UnsupportedFinding(ValueError):
    pass


@dataclass
class Spec:
    kind: str                # headers | unauth | cors | cookie | dom
    check_id: str
    fid: str
    path: str
    method: str
    base_url: str
    provenance: str
    expected: str
    title: str
    notes: list = field(default_factory=list)

    @property
    def ident(self) -> str:
        return re.sub(r"[^0-9a-zA-Z]", "_", self.fid).lower()


def check_base_url(url: str) -> str:
    """Return a normalised http://host:port; refuse anything that is not loopback (nothing is contacted)."""
    u = _net("urllib.parse").urlsplit(url)
    if u.scheme != "http" or not u.hostname or u.path not in ("", "/") or u.query or u.fragment or u.username:
        raise ValueError("base URL must be http://host:port with no path, query or credentials")
    if not _is_loopback(u.hostname):
        raise ValueError(f"refused: {u.hostname!r} is not a loopback address (regression tests are loopback-only)")
    host = f"[{u.hostname}]" if ":" in u.hostname else u.hostname
    return f"http://{host}:{u.port or 80}"


def spec_from_finding(finding: dict, framework: str, base_url: str | None, options: dict | None) -> Spec:
    options = options or {}
    cid = finding["check_id"]
    kind = DYNAMIC_KINDS.get(cid) or STATIC_BROWSER_KINDS.get(cid)
    if kind is None:
        raise UnsupportedFinding(
            f"{cid} has no executable {framework} generator (supported: "
            + ", ".join(sorted(DYNAMIC_KINDS) + sorted(STATIC_BROWSER_KINDS)) + ")")
    if framework not in KIND_FRAMEWORKS[kind]:
        raise UnsupportedFinding(f"{cid} ({kind}) cannot be expressed in {framework}; use one of "
                                 + ", ".join(sorted(KIND_FRAMEWORKS[kind])))
    loc = finding.get("location") or {}
    if cid in DYNAMIC_KINDS:
        method, _, path = (loc.get("endpoint") or "").partition(" ")
        if not path:
            raise UnsupportedFinding("dynamic finding has no location.endpoint (METHOD /path)")
        notes = []
        if method not in ("GET", "HEAD", "OPTIONS"):
            notes.append(f"original request used {method}; the regression test only issues safe GET/OPTIONS requests")
        method = "GET"
    else:
        path, method, notes = options.get("page_path") or "", "GET", []
        if not path:
            raise UnsupportedFinding(f"{cid} is a static finding; a browser test needs the served page: pass page_path "
                                     "(--page-path /route) that renders the flagged code")
    if not PATH_RE.fullmatch(path) or path.startswith("//"):
        raise UnsupportedFinding(f"unsafe or malformed path {path!r}")
    base = options.get("base_url") or base_url
    if not base:
        raise ValueError("no target base URL: pass base_url (--base-url http://127.0.0.1:PORT); the run's recorded "
                         "host is used when available")
    base = check_base_url(base if "://" in base else "http://" + base)
    st = finding.get("status")
    prov = ("CONFIRMED finding" if st == "confirmed" else
            "CANDIDATE-DERIVED (unconfirmed " + ("dynamic observation" if cid in DYNAMIC_KINDS else "static match")
            + "; not a confirmed vulnerability)")
    return Spec(kind, cid, check_fid(finding.get("id")), path, method, base, prov,
                one_line(finding.get("expected_secure_behavior", "")), one_line(finding.get("title", "")), notes)


# ------------------------------------------------------------------------------------------ toolchain
def tools_dir() -> Path:
    return Path(os.environ.get("SECURITY_REGRESSION_TOOLS", str(Path.home() / ".cache" / "regr-tools")))


@dataclass
class Tools:
    root: Path
    py: str | None = None
    browsers: Path | None = None
    junit_jar: Path | None = None
    java: str | None = None
    javac: str | None = None


def discover_tools() -> Tools:
    r = tools_dir()
    t = Tools(root=r)
    py = r / "venv" / "bin" / "python"
    t.py = str(py) if py.exists() else None
    t.browsers = r / "pw" if (r / "pw").is_dir() else None
    jars = sorted((r / "junit").glob("junit-platform-console-standalone-*.jar")) if (r / "junit").is_dir() else []
    t.junit_jar = jars[-1] if jars else None
    t.java, t.javac = shutil.which("java"), shutil.which("javac")
    return t


SAFE_ENV_KEYS = ("PATH", "LANG", "LC_ALL", "HOME", "TMPDIR")      # same allow-list as security_runner.sandbox


def _limit_fn(*, address_space: bool, cpu_s: int = 600, nofile: int = 1024, fsize_mb: int = 64, mem_mb: int = 2048):
    """preexec hook: the repo sandbox's rlimit helper (CPU, AS, FSIZE) plus RLIMIT_NOFILE.

    Browsers and the JVM reserve huge virtual ranges, so RLIMIT_AS is applied to target apps only."""
    sandbox = importlib.import_module("security_runner.sandbox")
    base = sandbox._limits(cpu_s, mem_mb, fsize_mb, None)

    def apply():
        if address_space:
            base()
        else:
            resource.setrlimit(resource.RLIMIT_CPU, (cpu_s, cpu_s))
            resource.setrlimit(resource.RLIMIT_FSIZE, (fsize_mb << 20, fsize_mb << 20))
        resource.setrlimit(resource.RLIMIT_NOFILE, (nofile, nofile))
    return apply


def scrubbed_env(extra: dict | None = None) -> dict:
    """PATH/LANG/LC_ALL/HOME/TMPDIR only: no inherited secrets, no PYTHONPATH/NODE_OPTIONS/JAVA_TOOL_OPTIONS."""
    env = {k: os.environ[k] for k in SAFE_ENV_KEYS if k in os.environ}
    env.update(extra or {})
    return env


def run_cmd(argv: list[str], *, cwd: str, env_extra: dict, timeout: float = 180) -> tuple[int, str]:
    """argv-only (no shell) subprocess with a scrubbed environment and rlimits; returns (exit, combined output). -1 = timeout.

    Loopback is NOT an isolation boundary: the process shares this host's network namespace and filesystem."""
    try:
        p = subprocess.run(argv, cwd=cwd, env=scrubbed_env(env_extra), stdin=subprocess.DEVNULL, capture_output=True,
                           timeout=timeout, preexec_fn=_limit_fn(address_space=False))
    except subprocess.TimeoutExpired as e:
        return -1, ((e.stdout or b"") + (e.stderr or b"")).decode("utf-8", "replace")
    return p.returncode, (p.stdout + p.stderr).decode("utf-8", "replace")


def classify(code: int, out: str) -> str:
    """ok | failed | error. Only a real assertion failure after a successful HTTP probe is 'failed' (red);
    transport errors, unreachable targets, collection/compile errors and timeouts are 'error'."""
    if code == 0:
        return "ok" if not SKIPPED_RE.search(out) else "error"
    if code == 1 and ASSERT_RE.search(out) and STATUS_RE.search(out):
        return "failed"
    return "error"


def http_status(out: str) -> int | None:
    m = STATUS_RE.search(out)
    return int(m.group(1)) if m else None


# ------------------------------------------------------------------------------------------ target apps
ENV_APP_MEM = "SECURITY_REGR_APP_MEM_MB"


def app_mem_mb() -> int:
    """RLIMIT_AS (MiB) for the .py app started by `regression verify`: default 2048, override with SECURITY_REGR_APP_MEM_MB (256..65536)."""
    raw = os.environ.get(ENV_APP_MEM)
    if raw is None:
        return 2048
    if not re.fullmatch(r"[0-9]{1,6}", raw) or not 256 <= int(raw) <= 65536:
        raise ValueError(f"{ENV_APP_MEM} must be an integer number of MiB between 256 and 65536 (got {raw!r})")
    return int(raw)


class RunningApp:
    """Start a local python app script on a free loopback port (`python script --port N`) and stop it again."""

    def __init__(self, script: Path):
        self.script, self.proc, self.url, self._cwd = Path(script).resolve(), None, "", None

    def __enter__(self):
        if self.script.suffix != ".py" or not self.script.is_file():
            raise ValueError(f"app script not found or not a .py file: {self.script}")
        socket = _net("socket")
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        mem_mb = app_mem_mb()
        # Executes user code: scrubbed env (no inherited secrets), fresh cwd/HOME, rlimits. NOT network/filesystem isolation.
        tempfile = importlib.import_module("tempfile")
        self._cwd = tempfile.mkdtemp(prefix="regr-app-")
        self.proc = subprocess.Popen([sys.executable, str(self.script), "--port", str(port)], cwd=self._cwd,
                                     env=scrubbed_env({"HOME": self._cwd, "TMPDIR": self._cwd}),
                                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                     start_new_session=True, preexec_fn=_limit_fn(address_space=True, mem_mb=mem_mb))
        self.url = f"http://127.0.0.1:{port}"
        hc = _net("http.client")
        end = time.monotonic() + 15
        while time.monotonic() < end:
            if self.proc.poll() is not None:
                self.__exit__()
                raise RuntimeError(f"app {self.script.name} exited early (code {self.proc.returncode})")
            try:
                c = hc.HTTPConnection("127.0.0.1", port, timeout=1)
                c.request("GET", "/")
                c.getresponse().read()
                c.close()
                return self
            except OSError:
                time.sleep(0.1)
        self.__exit__()
        raise RuntimeError("app did not start listening in 15s")

    def __exit__(self, *a):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        if self._cwd:
            shutil.rmtree(self._cwd, ignore_errors=True)
            self._cwd = None
        return False


def fixture_script(which: str) -> Path:
    if which not in ("vulnerable", "fixed"):
        raise ValueError(f"unknown fixture {which!r}; use fixture:vulnerable or fixture:fixed")
    p = Path(__file__).resolve().parents[2] / "fixtures" / "regression" / f"{which}_app.py"
    if not p.is_file():
        raise ValueError(f"bundled fixture app {which!r} not found (only available in a source checkout): {p}")
    return p
