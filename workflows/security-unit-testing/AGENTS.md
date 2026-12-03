# Security unit testing: agent protocol

> Developer Preview. Copy this file into your project's `AGENTS.md` (or reference it from there). It tells an AI coding agent who does what, in what order, and which rules are not negotiable. It does not replace the skill it names; the skill holds the detail.

## Purpose
Write the negative security tests next to a feature (what must be rejected), and prove each one can fail, so a missing owner check, an unsigned-token path or a secret in a log line cannot pass CI. For the developer or owner of the changed code.

## When this workflow applies
- A new or changed endpoint, handler, middleware, validator, query, template or upload path.
- The request asks for authz, authn, validation, header, error-leakage or log tests, or "tests for this feature"; a permission model (roles, tenants, owners) exists without a matrix test.
- Does NOT apply when: one confirmed finding needs a durable regression test with evidence (`security-regression-generation`); the behaviour needs a running stack such as real TLS, proxy or CDN headers, cross-instance rate limits, cloud IAM or browser rendering, or a staging host (`api-security-testing`, `web-security-testing`, written scope first); the user wants a vulnerability review without tests (`security-code-review`); building the auth feature itself (`authn-authz-implementation`); plain functional tests with no security angle (the project's normal unit-testing workflow).

## Roles
| Role | Responsibility | May | Must not |
|---|---|---|---|
| Orchestrator | Reads `.agents/security-project-context.md`, asks the discovery questions, sequences tasks, writes the final report | Delegate, read the code under test, run the suite | Report coverage without the denominator; skip the red run |
| Specialist | Enumerates abuse cases, writes table-driven tests, controls and fixtures | Edit files under `tests/security/` and the permission map | Edit the control under test except in the temporary red step; weaken a test |
| Verifier | Runs red on the vulnerable variant, green on the fixed one, the full suite and random-order runs | Stash, revert temporarily or flip the fix toggle in the user's own repo, with their knowledge | Leave the tree in the red state; stash unrelated work |
| Reviewer | Fresh-context check that each test fails without its control and asserts denial strongly | Re-run red/green, read the permission map | See the Specialist's reasoning first; edit the tests |
| Human owner | Confirms the permission model and abuse cases; approves any stash or revert | Decide scope and handoffs | Be skipped when the permission map is unverified |

## Inputs required
- Language, framework and test runner already in use (do not introduce another); roles, tenants and ownership rules or where they are defined; how authentication works and where the check lives; where tests live and how CI runs them; the changed code or diff.
- Ask the Human owner when the permission model is not written down: the map is only as right as its author.

## Tasks
1. **Enumerate what must be rejected.** Job: list assets, actors and boundaries; write 5-15 one-line abuse cases. Owner: Specialist. Output: table in the test docstring or PR description. Evidence: each case maps to a test id; per `test-design-attacker-view.md`.
2. **Pick the oracle.** Job: status and body shape, state check after the call, `caplog`/spy for logs, header map. Owner: Specialist. Output: oracle per rule. Evidence: no assertion on exact message wording or driver error strings.
3. **Write table-driven tests** in `tests/security/`, generating authorization cases from a permission map, plus a test that fails when a route has no map entry. Owner: Specialist. Output: `tests/security/` files, `tests/security/permission_map.py` (or `.js`). Evidence: one parametrized function per rule, attacker-oriented ids.
4. **Add a control test** per group (valid caller succeeds). Owner: Specialist. Output: control tests. Evidence: a 401 is shown to come from the rule, not a broken fixture.
5. **Use synthetic, deterministic fixtures.** Job: in-memory state per test, fixed users and ids, forged tokens built in the test, no network. Owner: Specialist. Output: `tests/conftest.py` fixtures. Evidence: no real data, no outbound calls.
6. **Prove red then green.** Job: run against the vulnerable or unfixed code, capture failures, restore, capture passes. Owner: Verifier. Output: red and green command output. Evidence: failing test ids on red, final pass line on green, `git status` shows only the intended diff.
7. **Check the oracle is not vacuous.** Job: for each injection or leakage test confirm the harmless marker would succeed on the vulnerable code. Owner: Verifier. Output: note per test. Evidence: the test went red on the vulnerable variant.
8. **Wire into CI** as a separate fast job or marker; each test under about 100 ms. Owner: Specialist. Output: CI fragment or marker. Evidence: run time recorded.
9. **Report.** Job: rules covered vs identified, guards, handed-off items, red and green output. Owner: Orchestrator, after Reviewer pass. Output: report. Evidence: commands and counts.

## Strict protocol
All rules in [PROJECT-WIDE-RULES.md](../PROJECT-WIDE-RULES.md) apply. In addition:

1. MUST write the abuse-case list (task 1) before writing any test, and MUST NOT write tests only for the happy path.
2. MUST show each test red on the vulnerable or unfixed variant for the right reason (a failing assertion about the security property, not an `ImportError`, missing fixture or 500 from a bad fixture) before showing it green.
3. MUST ensure every security test fails on a vulnerable variant; a test that passes on both variants MUST be labelled a guard, not a fix, in the report.
4. MUST NOT report wrong-key, `alg: none` or tampered-payload token tests as proof of the algorithm allowlist; they are regression guards.
5. MUST include the three cells for every authorization rule: wrong role, wrong owner, wrong tenant (admin of tenant A must not reach tenant B), and MUST assert both the denial status (`403` or `404` as the app defines) and no side effect.
6. MUST add an anonymous-rejected test and a policy entry for every protected route, and MUST include a completeness test that fails when a route has no map entry.
7. MUST NOT mock the guard, patch the authorization function to allow, or disable the control under test inside the test.
8. MUST NOT weaken, skip, `xfail` or loosen an assertion to reach green; if red was inconvenient, the cause is fixed or reported.
9. MUST use only harmless markers (a quote, `<b id=marker>`) as payloads and synthetic fixtures; MUST NOT send requests to any host except the in-process app.
10. MUST use `git stash` or revert only in the user's own repo with their knowledge, toggle one fix per run, MUST NOT stash unrelated work, and MUST restore and confirm `git status` and `git diff --stat` at the end.
11. MUST NOT assert on exact message text or a database error string; error tests assert status class and absence of stack trace, query, path or exception class name.
12. MUST run the new tests twice in random order and the whole suite once, and MUST report denominators ("rules covered / rules identified") with "these checks passed", never "the endpoint is secure".
13. MUST write down, as NOT checked, every behaviour left to integration or dynamic testing (TLS, CDN headers, cross-instance rate limits, races, browser rendering, IAM), and MUST say that the permission map was or was not reviewed by the product owner.
14. MUST NOT copy or read a real-looking secret found in a fixture, `.env.example` or config; MUST tell the user to rotate it and use an obviously fake canary.
15. MUST name tests as `test_<actor>_cannot_<action>_<resource>` (or attacker-readable parametrize ids) and keep each test under about 100 ms, with no sleeps or network.

## Outputs and evidence
- Files: `tests/security/` tests (`test_authz_*.py`, `test_authn.py`, `test_input_*.py`, or `*.test.js`), `tests/security/permission_map.py` or `.js`, shared fixtures in `tests/conftest.py`, the `@pytest.mark.security` marker or a Jest path pattern, a CI job `security-tests`.
- Evidence: commands such as `SUT_FIXED=0 pytest -q tests/security` (red, failing ids listed) and `SUT_FIXED=1 pytest -q tests/security` (green) where the template toggle is used, or the stash/revert equivalent; library versions; counts; random-order runs.
- Report lists: rules identified, rules with tests, guards, red/green evidence, handed-off items.
- Wording: "these checks passed"; guards labelled; no claim that the endpoint or application is secure.

## Definition of done
- [ ] 5-15 abuse cases listed; each has a test or a stated handoff.
- [ ] Authorization tests cover wrong role, wrong owner, wrong tenant, anonymous, with a control test per group.
- [ ] Red run captured on the vulnerable variant with failing ids and the right reason; green run captured.
- [ ] Guards labelled; vacuous oracles checked.
- [ ] Tests are synthetic, deterministic, offline, under about 100 ms each.
- [ ] Full suite run once and new tests run twice in random order.
- [ ] Working tree equals the intended diff after any stash, revert or toggle.
- [ ] Reviewer confirmed in a fresh context that tests fail without the control.
- [ ] What was NOT checked is written down.

## Stop and escalate
Stop and ask the Human owner when:
- the permission model or ownership rules are unknown or contradictory;
- a requested check needs a live host, a staging URL or anything not in written scope;
- the red run cannot be produced (no usable history and no toggle) or fails for the wrong reason;
- a real-looking secret appears in a fixture or config;
- the only way to green is to weaken, skip or mock the control;
- a stash or revert would touch work that is not the fix under test.

## Skills and references used
- [security-unit-testing SKILL](../../skills/security-unit-testing/SKILL.md)
- [test-design-attacker-view](../../skills/security-unit-testing/references/test-design-attacker-view.md)
- [authorization-matrix-recipe](../../skills/security-unit-testing/references/authorization-matrix-recipe.md)
- [pytest-patterns](../../skills/security-unit-testing/references/pytest-patterns.md)
- [jest-vitest-supertest-patterns](../../skills/security-unit-testing/references/jest-vitest-supertest-patterns.md)
- [red-green-discipline](../../skills/security-unit-testing/references/red-green-discipline.md)
- [ci-conventions-and-scope](../../skills/security-unit-testing/references/ci-conventions-and-scope.md)
- [VERIFICATION-NOTES](../../skills/security-unit-testing/references/VERIFICATION-NOTES.md)
