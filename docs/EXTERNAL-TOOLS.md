# External tools (osv-scanner, gitleaks, semgrep)

Three reviewed checks are executed by real third-party tools instead of built-in regex rules. They are
**experimental**, **opt-in**, and their output is treated like every other result: a *candidate*, never a
confirmed vulnerability.

| Check | Tool (pinned) | What it does |
|---|---|---|
| SEC-SC-020 | osv-scanner 2.7.1 | known-vulnerable pinned dependencies in `package-lock.json`, `yarn.lock`, `requirements*.txt`, `poetry.lock`, `Pipfile.lock`, `go.mod` |
| SEC-SC-021 | gitleaks 8.30.1 | hard-coded secrets in repository files (gitleaks default ruleset, built into the binary) |
| SEC-WEB-100 | semgrep 1.187.0 | SAST with the small ruleset bundled in `security_runner/data/semgrep/security-skills-rules.yml` (Python, JS/TS, Java). Registry rules are never used |

## Setup (user space, no sudo)

```
security-skills tools status                 # what is installed / ready, and why not
security-skills tools install all            # or: install osv-scanner | gitleaks | semgrep
security-skills tools update-db osv-scanner  # NETWORK, run by you; ~270 MB (npm, PyPI, Go)
security-skills audit ./project --external-tools auto     # or SECURITY_SKILLS_EXTERNAL_TOOLS=auto
```

Install root: `$SECURITY_SKILLS_TOOLS_DIR`, else `~/.local/share/security-skills/tools` (created on first install). Disk use is roughly 21 MB (gitleaks) + 56 MB (osv-scanner) +
380 MB (semgrep venv) + 270 MB (OSV database).

Installer guarantees:

* exact versions pinned in `security_runner/external/registry.py`; no "latest";
* osv-scanner / gitleaks: official GitHub release assets only (https, host allow-list checked on every
  redirect hop). The installer downloads the **published checksum file** and requires it to agree with the
  SHA-256 pinned in the code **and** the downloaded bytes to match; any mismatch refuses to install;
* semgrep: installs only from the shipped lockfile `security_runner/data/semgrep/semgrep-1.187.0-<arch>-requirements.txt`
  (x86_64 or aarch64), which pins semgrep and every transitive dependency by SHA-256. pip runs with
  `--require-hashes --no-deps` in its own venv, so any wheel whose hash is not in the lockfile is refused.
  Only CPython 3.10-3.14 manylinux wheels are covered by the lockfiles. pip runs with a scrubbed environment: it
  ignores `PIP_*`, `PYTHONPATH` and proxy variables; a proxy is honoured only through `SECURITY_SKILLS_PIP_PROXY`.
  `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE` and `CURL_CA_BUNDLE` are dropped too, so behind a TLS-intercepting corporate proxy pip cannot see your corporate CA by default. Downloads stay protected without trusting the transport: every wheel is checked against the SHA-256 hashes pinned in the lockfile (`--require-hashes`), so a tampered or substituted file is refused whatever CA signed the connection. To make pip trust a corporate CA, point the opt-in `SECURITY_SKILLS_CA_BUNDLE` at the absolute path of a PEM file (it must exist; it is passed to pip as `PIP_CERT`, `SSL_CERT_FILE` and `REQUESTS_CA_BUNDLE`, nothing else is inherited), and set `SECURITY_SKILLS_PIP_PROXY` to your proxy URL. Example: `SECURITY_SKILLS_PIP_PROXY=http://proxy.corp:3128 SECURITY_SKILLS_CA_BUNDLE=/etc/ssl/corp-ca.pem security-skills tools install semgrep`.
  The lockfiles are package data of the wheel, so `tools install semgrep` works from a wheel install;
* no installer script is ever executed; refuses to run as root;
* at every run the binary is re-hashed and compared with the pin and the install record (semgrep: the
  `semgrep-core` native binary and the entrypoint script), and `--version` must report the pinned version.

## Execution model

* `audit` stays offline and does not use these tools unless you pass `--external-tools auto` (or set the
  env var). Without it the three checks are `blocked` ("disabled by policy").
* Each tool runs through `security_runner.sandbox.safe_run`: argv only, scrubbed environment, private
  `HOME`, wall-clock timeout, output cap, resource limits, and `unshare -rn` (no network namespace). If
  network isolation is unavailable the tool is **not run** unless `SECURITY_SKILLS_ALLOW_NO_ISOLATION=1`
  (recorded as `isolation_waived`).
* The tool sees a **private staged copy** of exactly the files that are hashed: symlinks and oversized files
  are skipped (and make a clean result `inconclusive`), and target-controlled tool configuration
  (`.gitleaks.toml`, `.gitleaksignore`, `osv-scanner.toml`, `.semgrepignore`, `.gitignore`, `# gitleaks:allow`,
  `nosem`) is ignored so a repository cannot suppress its own findings.
* osv-scanner runs `--offline --offline-vulnerabilities --no-resolve` against the cached database (no
  deps.dev resolution). Missing/modified database, or an ecosystem without a database, means `blocked`.
  Databases older than 14 days add a note. `go.sum` alone is not parsed by osv-scanner 2.7.1 and is reported
  as unsupported (never as a pass).
* gitleaks runs with `--redact`, a dedicated findings exit code (77, so tool errors stay distinguishable),
  and the secret/match fields are dropped by the parser. **Secret values are never stored**; the evidence
  snippet is `[secret redacted: gitleaks rule <id>]`.
* semgrep runs `--metrics=off --disable-version-check --config <bundled rules> --disable-nosem`; the same
  command fails under `unshare -rn` when pointed at a registry config (tested).

Outcome mapping (explicit per tool): osv-scanner exit 0 = no findings, 1 = findings, anything else (127/128/..)
= `blocked`; gitleaks 0 / 77 likewise; semgrep 0 (findings come from the JSON; parse errors or unscanned files
make the result `inconclusive`). Timeout, crash, unparsable or truncated output, or an exit code that
contradicts the report = `blocked`, never `pass`. An incomplete scan that found nothing is `inconclusive`.

Severity is conservative: it can only stay at or below the reviewed check's severity. osv: CVSS >= 7 high,
>= 4 medium, otherwise (or unknown) low. semgrep: ERROR medium, WARNING low, INFO info. Finding confidence is
the check's (medium / medium / low), so default gating (`--gate candidates`) does not fail on them; use
`--strict` or `confirm` as for any other candidate.

## Execution evidence and `verify`

An executed external check records, in `executions[].external`: tool, exact version, architecture, binary
SHA-256, redacted argv (staging paths replaced by `<stage>`/`<rules>`), exit code, elapsed seconds,
SHA-256 of the raw tool output (UTF-8 stdout) and its size, network-isolation flag, truncation/skips, plus
the osv database identity or the semgrep ruleset SHA-256. `assets` lists the files the tool really
examined with their SHA-256, re-checked against the target by `verify --target`.

`security-skills verify` (and the integrity gate inside `audit`) rejects an executed external check that:
lacks any of that evidence; names an unregistered tool or one that differs from the check; reports a version
other than the pinned one or a binary hash other than the pinned build; has an exit code that is not a
completed-run code or contradicts the outcome; lacks the required offline/safety flags or has forbidden ones;
(semgrep) is not bound to the bundled ruleset hash; (osv) lacks the database identity; was not network
isolated; or whose assets/lines do not match the target. `verify --target T --findings` additionally
**re-executes** the tool on a fresh staged copy and marks findings it cannot reproduce `rejected` (or
`needs_validation` when the tool is unavailable).

Honest limit: structural verification cannot prove that a tool really ran if an attacker can also recompute
the hash chain; sign manifests (`--hmac-key-env`) and re-verify with `--findings` for that.

## Not supported / known limits

* Linux x86_64 and aarch64 only (pins exist for both; the aarch64 binary hashes of gitleaks/semgrep-core are
  verified through the archive/wheel hash only).
* OSV database covers npm, PyPI and Go; other ecosystems are not covered by the SEC-SC-020 file globs.
* The bundled semgrep ruleset is intentionally tiny (10 rules); it is not a replacement for a full SAST
  program. SEC-WEB-100 only runs when the web domain is detected or requested (`--type web`).
* gitleaks scans the working tree only. `.git` history is never scanned.
* osv-scanner takes ~15 s per run (database load).

## SEC-SC-021 coverage: inconclusive, not pass

gitleaks has a built-in path allowlist and the staged copy is bounded, so a clean run does not mean every file was
examined. SEC-SC-021 is `inconclusive` (never `pass`) whenever:

* a staged file matches gitleaks' built-in path allowlist: images, fonts, documents, PDFs, binaries, sockets,
  `go.mod`/`go.sum`, lockfiles such as `package-lock.json`, `yarn.lock`, `poetry.lock`, `Pipfile.lock`, and
  `vendor/`, `node_modules/` and Gradle wrapper paths;
* a non-empty `SKIP_DIRS` set or a symlinked directory exists in the tree;
* the 5000-file cap was hit;
* any file was skipped (symlink, oversized, unreadable).

If every file was skipped the check is `blocked`. An osv-scanner database older than 14 days makes SEC-SC-020
`inconclusive`. Expect `inconclusive` on any repository that contains lockfiles.

How to read SEC-SC-021, especially on JavaScript and Go repositories: a normal JS or Go project contains `package-lock.json`/`yarn.lock`/`go.sum`, `node_modules/`, `vendor/`, build output (`build/`, `dist/`), a `.venv`, images and a `.git` directory, so this check will usually be `inconclusive` there. That is intended, not a bug. `pass` means only: gitleaks' default ruleset found no secret in the files it was allowed to scan, and no file was excluded, skipped or capped. It does not mean the repository is free of secrets; in particular it says nothing about git history (`.git` is never scanned, only noted), files inside skipped directories, lockfiles, binaries or images, or secrets the default rules do not recognise. `inconclusive` means no secret was found in what was scanned but part of the tree was not; the note names the excluded files and directories, so check those yourself (for example with a history scan: `gitleaks git`, outside this tool). To get a definite answer, scan a checkout without dependency and build directories. Note that `--strict` or a `--fail-on` gate exits 1 on `inconclusive`, so JS and Go repositories will fail such a gate until you accept or exclude the check. With `--fail-on` (other than
`never`) or `--strict`, an opted-in external tool that ends `blocked` or `inconclusive` makes `audit` exit 1 with
a message such as `gate: external tool SEC-SC-021 blocked: <reason>`.

## Open residual risks

* Unix sockets reachable from the no-network namespace: `unshare -rn` removes network interfaces but there is no
  mount isolation, so a filesystem unix socket a tool can reach is not blocked.
* Hash-then-exec window: the binary is hashed and then executed from a user-writable tools directory; a process
  running as you could swap it in between.
* Without `--hmac-key-env`, forged evidence is self-attesting (an attacker who can edit the file can recompute the chain).
* The OSV database download is unsigned (it is verified only against what you downloaded, not an upstream signature).
