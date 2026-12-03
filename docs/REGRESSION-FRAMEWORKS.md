# Executable regression frameworks (experimental)

`security-skills regression generate` turns a finding into a test that asserts only the secure
behaviour. `regression verify` proves it red on a vulnerable target and green on a fixed one.

| Framework | Executable here | Finding classes |
|---|---|---|
| pytest | yes (static rule re-check, unchanged) | any static rule |
| schemathesis | yes (pytest + schemathesis 4.34.2) | SEC-API-053 unauthenticated access (expect 401/403), SEC-API-054 CORS, SEC-API-056 nosniff header; operation must be in the OpenAPI document |
| playwright | yes (Python playwright 1.65.2, headless Chromium) | SEC-API-053/054/056 plus, from static findings with `--page-path`, SEC-WEB-001 cookie flags and SEC-WEB-002 DOM sink (harmless marker element in the URL fragment) |
| junit | yes (JUnit 5, `java.net.http.HttpClient`, junit-platform-console-standalone 1.11.4, Java 21) | SEC-API-053/054/056 |
| xctest, espresso | no | `generate` refuses with "not supported / not executable in this environment" (needs macOS/Xcode or Android SDK + emulator; no unverifiable template is emitted) |

SEC-API-055 (Host header) has no executable generator: the Schemathesis and JUnit (`java.net.http.HttpClient`)
templates cannot express it (those clients do not let a test set `Host`). Playwright's `APIRequestContext` can send a custom
`Host` header, so a Playwright generator is possible but is not implemented.

> **WARNING: `regression verify` executes code.** It runs the generated test file and any `.py` app you pass
> (`--vulnerable/--fixed app.py`) with your user privileges. It refuses to run without an explicit `--allow-execute`.
> The environment is scrubbed (only `PATH, LANG, LC_ALL, HOME, TMPDIR`; no secrets, `PYTHONPATH`, `NODE_OPTIONS`,
> `JAVA_TOOL_OPTIONS`) and rlimits apply (CPU, file size, open files; address space for apps), but **loopback is not
> isolation**: the processes share this host's network namespace and filesystem. Only verify tests you generated from
> findings you trust, against apps you would run anyway. Use a dedicated output directory: pytest loads any
> `pytest.ini` found in or above it (`conftest.py` is disabled).

## Usage

```
security-skills regression generate --results dynamic-run.json --finding FIND-XXXX \
    --framework junit --output-dir out --accept-candidate [--base-url http://127.0.0.1:PORT] [--page-path /page]
security-skills regression verify --test out/RegressionTest_FIND_XXXX.java \
    --vulnerable fixture:vulnerable --fixed fixture:fixed --allow-execute
```

`--vulnerable/--fixed` accept a loopback `http://host:port` URL, a local `.py` app (started as
`python app.py --port N` on a free loopback port and stopped afterwards) or the bundled
`fixture:vulnerable|fixed` apps (`fixtures/regression/`, source checkout only). Verify states:
`VERIFIED`, `NOT_VERIFIED`, `ERROR`, `BLOCKED` (toolchain missing; nothing is faked).
Generated tests are run with `pytest -q -s`. A skipped test never counts as green. `VERIFIED` requires: the test fails an assertion (`AssertionError` /
`AssertionFailedError`) on the vulnerable target in two consecutive runs, passes on the fixed target, and each target answered
the generated test's reachability probe with a real HTTP response (not 404, not 5xx; reported as `red_http`/`green_http`).
Connection errors, dead or connection-dropping servers, timeouts and compile errors are `ERROR` (probe failures exit 4), never
a red. A fixed app that answers 403 for everything while the vulnerable one returns 404 is `NOT_VERIFIED`.
`generate` for a `confirmed` finding checks the results file digest (and the HMAC with `--hmac-key-env`); without a key
the digest only detects edits after sealing, it does not authenticate the file.

## Guarantees

- Loopback only: non-loopback base URLs are refused at generation, at verify, and again inside the
  generated test (exit code 3), where the WHOLE URL must full-match `http://(localhost|127.x.x.x|[::1])[:port]`
  (so `http://evil.invalid\@127.0.0.1:9` is refused). Redirects are not followed (JUnit).
- Finding ids must match `^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`; `expected_secure_behavior` and `title` are reduced to one line of
  printable ASCII without quotes, backslash, backtick, `$` or braces before being embedded in generated code or comments.
- Generated files are never written through a symlink; `verify` rejects test file names starting with `-`.
- Only inert markers are used: `https://evil.invalid` as Origin, `regr-marker-7f3a` as a harmless DOM element. No exploit payloads.
- Provenance is in every file: `CONFIRMED finding` or `CANDIDATE-DERIVED`. Dynamic findings are
  candidates until confirmed, so generation needs `--accept-candidate`.
- Output inside the target tree is refused; application source is never modified. Paths from the
  finding are validated against a strict character set before being embedded in generated code.
- `localhost` is accepted by name in generated Python tests without DNS verification; prefer `127.0.0.1`.

- A generated schemathesis/Playwright/JUnit file never ends your pytest or JVM session when the target is down or refused: outside `regression verify` it calls `pytest.skip(..., allow_module_level=True)` / a JUnit assumption, with the reason in the message, so your other tests still run and report. Only `regression verify` sets `SECURITY_REGR_VERIFY=1`, which switches the file to hard exits (3 refused, 4 unreachable) so that an unreachable target is `ERROR`, never `VERIFIED`. A skipped file proves nothing: check the skip reason in CI output (`pytest -rs`).
- Legacy pytest tests (`regression verify --test ... --vulnerable DIR --fixed DIR`): both arguments must be existing directories (otherwise exit 2), and red counts only when the vulnerable run fails the test's own assertion (`still reproduces at`); a crash that also exits 1 is `NOT_VERIFIED`.
- The `.py` app that `verify` starts runs with `RLIMIT_AS` of 2 GiB (plus CPU, file-size and open-file limits). Apps importing heavy native stacks (numpy, torch, some ORMs) may exceed it and fail with "exited early". Raise it with `SECURITY_REGR_APP_MEM_MB` (integer MiB, 256..65536, default 2048; an invalid value is refused). The test processes themselves (Chromium, JVM) have no address-space limit.

## Toolchain (user space, outside the repo)

Default `~/.cache/regr-tools` (override with `SECURITY_REGRESSION_TOOLS`):

```
python3 -m venv venv && venv/bin/pip install schemathesis==4.34.2 playwright==1.65.2 pytest==9.2.0 requests==2.34.2
PLAYWRIGHT_BROWSERS_PATH=$PWD/pw venv/bin/playwright install chromium-headless-shell   # ~280 MB
mkdir junit && curl -fLo junit/junit-platform-console-standalone-1.11.4.jar \
  https://repo1.maven.org/maven2/org/junit/platform/junit-platform-console-standalone/1.11.4/junit-platform-console-standalone-1.11.4.jar
echo "b016ef6b1c3454d6d7c2c88ce081dabf289699686af6622d6e4e2e1b54b4a2fc  junit/junit-platform-console-standalone-1.11.4.jar" | sha256sum -c -
# (sha1 44650aaff63a4dbb63cb0bf0f3725a4eb9406da1; both match Maven Central's published .sha256/.sha1 files)
```

Pip installs are version-pinned but not hash-checked (use `pip install --require-hashes -r` with your own lock file for
that); `playwright install` downloads Chromium from `cdn.playwright.dev` over HTTPS with no independent checksum.
Tests that need an absent toolchain skip in the suite; `verify` reports `BLOCKED`.

## Limitations

Generators cover header/status/CORS/cookie/DOM-sink classes only; stateful findings (BOLA, logout,
lockout) are not expressible without identities and are refused. The DOM check detects a markup
sink for one fragment pattern, not all XSS: it only detects sinks that decode the hash (e.g. `decodeURIComponent`), because
Chromium percent-encodes `<`/`>` in fragments, so a vulnerable page that inserts `location.hash` undecoded reports `NOT_VERIFIED`. Schemathesis runs only the documented operation
(coverage phase disabled).
