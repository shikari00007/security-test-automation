# Agent workflows

One `AGENTS.md` per security workflow. Each file tells an AI coding agent **who does what, in what order, and which rules are not negotiable**, and points at the skill that holds the detail. They are Developer Preview guidance, not a guarantee that an agent will follow them; verify the evidence they ask for.

## How to use
1. Install the skills: `npx skills add shikari00007/security-test-automation` (the skills are installed; these workflow files are **not**, copy what you need).
2. Copy the workflow file you want into your project's `AGENTS.md` (or add a line to your `AGENTS.md`/`CLAUDE.md` such as `For authentication work, follow workflows/authn-authz-implementation/AGENTS.md`), and keep [PROJECT-WIDE-RULES.md](PROJECT-WIDE-RULES.md) next to it because every file links to it.
3. Name the workflow in your prompt when it matters ("follow the secrets-management workflow").

## The workflows
| Workflow | Use it when | Skill |
|---|---|---|
| [threat-modeling](threat-modeling/AGENTS.md) | designing a feature or changing trust boundaries | `threat-modeling` |
| [secure-coding-patterns](secure-coding-patterns/AGENTS.md) | writing code that handles untrusted input, files, queries, requests | `secure-coding-patterns` |
| [authn-authz-implementation](authn-authz-implementation/AGENTS.md) | adding login, sessions, tokens, roles, tenant checks | `authn-authz-implementation` |
| [secrets-management](secrets-management/AGENTS.md) | handling keys, config, a leaked secret | `secrets-management` |
| [security-unit-testing](security-unit-testing/AGENTS.md) | writing tests that prove a security property | `security-unit-testing` |
| [security-code-review](security-code-review/AGENTS.md) | reviewing a diff or pull request | `security-code-review` |
| [vulnerability-triage-and-fix](vulnerability-triage-and-fix/AGENTS.md) | a scanner alert, advisory or reported bug | `vulnerability-triage-and-fix` |
| [security-ci-cd-integration](security-ci-cd-integration/AGENTS.md) | adding security gates to a pipeline | `security-ci-cd-integration` |
| [security-audit](security-audit/AGENTS.md) | running a scoped audit with the runner skills and optional CLI | `security-start`, `security-do` and the other runner skills |

## Typical order on a feature
`threat-modeling` -> `secure-coding-patterns` / `authn-authz-implementation` / `secrets-management` -> `security-unit-testing` -> `security-code-review` -> `security-ci-cd-integration`; a reported issue goes to `vulnerability-triage-and-fix`; a periodic scoped audit uses `security-audit`.

## Shared structure and rules
Every file has the same sections (see [TEMPLATE.md](TEMPLATE.md)): Purpose, When this workflow applies, Roles, Inputs required, Tasks, Strict protocol, Outputs and evidence, Definition of done, Stop and escalate, Skills and references used. A test (`tests/test_workflows.py`) checks the structure and that every link and named skill exists. It cannot check that an agent obeys the rules.

The roles are logical: one agent can play several, but the **Reviewer** must work in a fresh context and the **Human owner** is never replaced by an agent for scope, authorisation, rotation or publishing decisions.
