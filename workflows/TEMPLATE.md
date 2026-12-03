# <Workflow name>: agent protocol

> Developer Preview. Copy this file into your project's `AGENTS.md` (or reference it from there). It tells an AI coding agent who does what, in what order, and which rules are not negotiable. It does not replace the skill it names; the skill holds the detail.

## Purpose
One or two sentences: the outcome this workflow produces and for whom.

## When this workflow applies
- Triggers (concrete situations).
- Does NOT apply when: (name the neighbouring workflow to use instead).

## Roles
| Role | Responsibility | May | Must not |
|---|---|---|---|
(Orchestrator, Specialist, Reviewer, Verifier, Human owner; only the roles this workflow really needs. The Reviewer works in a fresh context and has not seen the Specialist's reasoning.)

## Inputs required
What the agent must have before starting, and what to ask the human owner for if missing.

## Tasks
Numbered jobs. Each: **Job** (what), **Owner** (role), **Output** (artifact), **Evidence** (what proves it was done).

## Strict protocol
Numbered rules, each starting with MUST or MUST NOT, each testable by a reviewer. Include the project-wide rules that apply.

## Outputs and evidence
The artifacts the workflow leaves behind and how findings are worded (candidates, not confirmed vulnerabilities, unless verified with recorded evidence).

## Definition of done
A checklist. Include "what was NOT checked is written down".

## Stop and escalate
Conditions where the agent stops and asks the human owner (scope doubt, secrets seen, destructive or outward action, failing evidence).

## Skills and references used
Skills (by directory name under `skills/`) and the reference files that carry the detail.
