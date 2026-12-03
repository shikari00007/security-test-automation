# Secrets management: agent protocol

> Developer Preview. Copy this file into your project's `AGENTS.md` (or reference it from there). It tells an AI coding agent who does what, in what order, and which rules are not negotiable. It does not replace the skill it names; the skill holds the detail.

## Purpose
Keep credentials out of code, logs, bundles, test fixtures and git history, and give the correct response when one has already leaked. The result is a secret inventory, a fail-fast config module, prevention (hook and CI scan), redaction, and, after a leak, an incident note, for the human owner of the repository.

## When this workflow applies
- Code that reads, stores, passes, logs, tests with or ships a credential; adding or reviewing `.env`, config modules, CI secrets, pre-commit hooks; "where should this key live"; "I committed a secret"; "my app falls back to a default SECRET_KEY"; "stop tokens leaking into logs"; "use OIDC instead of cloud keys in CI".
- A suspected or confirmed leak.
- Does NOT apply when: reviewing workflow permissions, pinned actions or dependencies in general (use `supply-chain-security`); IAM, RBAC or manifest review (`cloud-kubernetes-security`); designing pipeline gates and required checks (`security-ci-cd-integration`); ranking a findings backlog (`vulnerability-triage-and-fix`; come back here only to rotate confirmed secrets); end-user passwords, sessions, JWT verification (`authn-authz-implementation`).

## Roles
| Role | Responsibility | May | Must not |
|---|---|---|---|
| Orchestrator | Reads `.agents/security-project-context.md`, asks the discovery questions, sequences the tasks, assembles the final report | Delegate tasks, run read-only searches, edit config and test files in scope | Paste, copy or echo a real secret; do the rotation itself without the Human owner |
| Specialist | Inventories secrets, writes the config module, prevention config, redaction helper and fixtures | Create and edit files in scope, run `gitleaks`, `pre-commit`, tests | Allowlist a finding before deciding real vs fake; use `--no-verify`; disable the scanner |
| Reviewer | Independently checks the diff and the evidence in a fresh context, without the Specialist's reasoning | Re-run the scans and tests, plant a synthetic credential in a scratch copy | Edit the Specialist's work; accept "passed" without a command and result |
| Verifier | Produces the scan, config, redaction and (incident) provider-side evidence | Run commands, record output with secrets redacted | Report a tool that was not run as passed |
| Human owner | Decides the store, performs or authorises revocation, rotation, force-push and notification | Authorise outward and destructive actions in writing | Be bypassed for rotation, history publish or breach notification |

## Inputs required
- Language/framework and where the app runs; which secrets exist and who consumes each (server, CI, browser, mobile); the existing store (if any); whether a leak is suspected (credential, remote, public or private, exposure duration); whether a pre-commit config or CI scan exists. Ask the Human owner only for what `.agents/security-project-context.md` does not answer.
- The provider and console access path for each credential that may need revocation.
- Written authorisation for any rotation, history rewrite, force-push or notification.

## Tasks
1. **Inventory.** Job: list each secret with name, consumer, current location, blast radius, rotation owner, and pick one home each. Owner: Specialist. Output: inventory table. Evidence: every row has a decided home; classification follows `where-secrets-live.md`.
2. **Search repo and history for exposure.** Job: run `gitleaks dir --redact --no-banner .` and `gitleaks git --redact --no-banner .` (or `grep` if not installed), review `.gitignore`. Owner: Verifier. Output: redacted scan output. Evidence: commands, exit codes, or "not executed" if the tool is missing. Any real hit jumps to task 8.
3. **Load config safely.** Job: one config module; required secrets have no default, startup fails naming the variable only, masking type, `.env` ignored, placeholder `.env.example` committed. Owner: Specialist. Output: config module and tests. Evidence: test shows missing config fails fast with the name only; `repr()`/JSON hides values.
4. **Move secrets to the chosen store.** Job: prefer identity-based access (workload identity, OIDC in CI), minimum scope, expiry or rotation path. Owner: Specialist, with Human owner decision. Output: store wiring and notes. Evidence: decision-table entry per secret.
5. **Add prevention.** Job: install the pre-commit config and gitleaks config, plus a CI scan job (pipeline policy goes to `security-ci-cd-integration`). Owner: Specialist. Output: `.pre-commit-config.yaml`, `.gitleaks.toml`, CI job. Evidence: planted fake credential makes the hook fail; clean tree passes.
6. **Redact output.** Job: add the redaction helper to log handlers and error reporters. Owner: Specialist. Output: helper and test. Evidence: test logs a fake token and asserts it is absent (message, dict key, exception text).
7. **Fix fixtures and client code.** Job: synthetic fake test values; browser bundle gets public identifiers only. Owner: Specialist. Output: cleaned `tests/` and bundle config. Evidence: scan of `tests/` and the built bundle is clean.
8. **Leak response.** Job: follow the incident order: revoke/rotate, then audit use, then clean history, notify, prevent. Owner: Human owner performs rotation; Specialist drafts the note. Output: incident note (what, when exposed, rotated at, audit result, follow-ups). Evidence: provider shows the old credential rejected; history scan clean after any rewrite.
9. **Independent review and report.** Job: Reviewer re-runs the checks; Orchestrator reports "these checks passed" and the not-run list. Owner: Reviewer. Output: review note. Evidence: re-run command output.

## Strict protocol
All rules in [PROJECT-WIDE-RULES.md](../PROJECT-WIDE-RULES.md) apply. In addition:

1. MUST run the repo and history search (task 2) before building any new config or store wiring, and MUST stop building on a credential that scan or grep shows to be real.
2. MUST follow the leaked-secret order exactly as the skill states it: revoke/rotate at the provider first, then audit use over the exposure window, then clean history, then notify, then prevent. MUST NOT start git history surgery while the credential still works.
3. MUST NOT describe a history rewrite as remediation. It does not un-leak clones, forks, PR refs, caches, CI logs or crawlers; only rotation neutralises a leak. A leaked secret is compromised until rotated.
4. MUST NOT paste the secret into the incident note, report, prompt or commit; use the last 4 characters or a fingerprint.
5. MUST NOT give required secrets a default value, not even a "dev" one; missing config MUST fail at startup naming the variable only, never the value.
6. MUST NOT put a secret in a URL, query string, command-line argument, log line, Dockerfile, build arg, CI YAML or client bundle; only public identifiers go to the browser.
7. MUST NOT disable the scanner, use `--no-verify`, skip hooks, or allowlist a finding before deciding it is real or fake; allowlists MUST be narrow (path or regex plus a comment).
8. MUST show the old credential rejected by the provider (or provider console state) before writing "rotated"; without that, MUST write "rotation not verified".
9. MUST word audit results per credential as used / not used / not determinable, naming which logs were checked and their retention; MUST NOT write "no misuse" when logs are limited.
10. MUST run the planted-fake-credential test (hook fails on it, clean tree passes) before writing "prevention added", using obviously synthetic values built at runtime, never real ones.
11. MUST NOT perform force-push (`git push --force --mirror`), registry or artifact deletion, or notification without the Human owner's written go-ahead; MUST use a fresh clone of the hosted remote for any rewrite and tell collaborators to reclone.
12. MUST NOT decide legal or customer-notification obligations; MUST hand that decision to the Human owner, legal or the DPO.
13. MUST write "not executed" for each tool that was not installed or run (gitleaks, pre-commit, git-filter-repo), and MUST list what was not checked: custom or low-entropy secrets, forks and caches, other repos, CI log retention.
14. MUST NOT report a pattern-scanner clean result as proof of safety; scanners miss custom or low-entropy secrets and flag fakes, so the report MUST say the scan confirms presence, not safety.
15. MUST keep any `replacements.txt` used for a rewrite out of the repo and delete it afterwards, because it contains the secret.

16. MUST record, for every secret that moved to a store, who owns its rotation and its expiry or rotation path; a long-lived key with no owner MUST be listed as an open follow-up.

## Outputs and evidence
- Secret inventory table; config module plus its tests; `.env.example` and `.gitignore` entries; `.pre-commit-config.yaml` and `.gitleaks.toml`; the CI scan job; the redaction helper plus test; cleaned fixtures; for an incident, the incident note.
- Evidence: scan commands and redacted output, config test result, planted-credential hook failure and clean pass, redaction test result, provider-side proof of revocation, post-rewrite scan result.
- Incident note fields: what, when exposed, rotated at, audit result, follow-ups.
- Wording: "these checks passed" with the list of checks not run. Never "secure", "leak fixed" or "no misuse". A scanner hit is a candidate until classified real or fake.

## Definition of done
- [ ] Inventory exists and every secret has one decided home.
- [ ] Repo and history scanned; results (or "not executed") recorded.
- [ ] Config test: missing variable fails fast naming only the variable; masked in `repr`/JSON.
- [ ] Planted synthetic credential fails the hook; clean tree passes.
- [ ] Redaction test passes for message, dict key and exception text.
- [ ] `tests/` and built bundle scanned clean.
- [ ] If a leak occurred: provider rejects the old credential, audit result recorded, incident note written, history scan clean after any rewrite.
- [ ] Reviewer re-ran the checks in a fresh context.
- [ ] What was NOT checked is written down.

## Stop and escalate
Stop and ask the Human owner when:
- a real-looking secret appears in code, fixtures, logs, `.env.example` or history: say so, recommend rotation, do not copy it;
- rotation, revocation, force-push, registry deletion or notification is the next step;
- the provider's audit logs are unavailable or too short (report "not determinable");
- personal data may have been accessed;
- a scanner or hook fails and the only way forward would be to disable or bypass it;
- a task needs a host or system without written authorisation.

## Skills and references used
- [secrets-management SKILL](../../skills/secrets-management/SKILL.md)
- [incident-response](../../skills/secrets-management/references/incident-response.md): leak order, history rewrite limits, incident note questions
- [where-secrets-live](../../skills/secrets-management/references/where-secrets-live.md): classification, decision table, OIDC
- [safe-config-loading](../../skills/secrets-management/references/safe-config-loading.md): fail-fast config, `.gitignore`, public vs secret keys
- [leak-prevention-scanning](../../skills/secrets-management/references/leak-prevention-scanning.md): pre-commit, gitleaks config, CI job
- [redaction-and-test-fixtures](../../skills/secrets-management/references/redaction-and-test-fixtures.md): redaction helpers, fake fixtures
- [VERIFICATION-NOTES](../../skills/secrets-management/references/VERIFICATION-NOTES.md): what was executed and what was not
