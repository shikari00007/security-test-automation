"""Structure checks for workflows/*/AGENTS.md (they cannot check that an agent obeys them)."""
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
WF = ROOT / "workflows"
FILES = sorted(WF.glob("*/AGENTS.md"))
HEADINGS = [
    "## Purpose", "## When this workflow applies", "## Roles", "## Inputs required", "## Tasks",
    "## Strict protocol", "## Outputs and evidence", "## Definition of done", "## Stop and escalate",
    "## Skills and references used",
]
EXPECTED = {
    "threat-modeling", "secure-coding-patterns", "authn-authz-implementation", "secrets-management",
    "security-unit-testing", "security-code-review", "vulnerability-triage-and-fix",
    "security-ci-cd-integration", "security-audit",
}
RULES_LINE = "All rules in [PROJECT-WIDE-RULES.md](../PROJECT-WIDE-RULES.md) apply. In addition:"
OVERCLAIMS = re.compile(r"production[- ]ready|guarantee[sd]? (?:security|safety)|fully secure|100% secure|no false positives", re.I)


def test_expected_workflows_exist():
    assert {p.parent.name for p in FILES} == EXPECTED


def test_template_and_shared_files_exist():
    for name in ("README.md", "TEMPLATE.md", "PROJECT-WIDE-RULES.md"):
        assert (WF / name).is_file()


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.parent.name)
def test_sections_in_order(path):
    text = path.read_text(encoding="utf-8")
    assert text.splitlines()[0].endswith(": agent protocol"), "title must end with ': agent protocol'"
    pos = -1
    for h in HEADINGS:
        i = text.find("\n" + h + "\n")
        assert i > pos, f"{path}: missing or out-of-order section {h}"
        pos = i


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.parent.name)
def test_strict_protocol_rules(path):
    text = path.read_text(encoding="utf-8")
    section = text.split("\n## Strict protocol\n", 1)[1].split("\n## ", 1)[0]
    assert RULES_LINE in section, f"{path}: Strict protocol must start by linking PROJECT-WIDE-RULES.md"
    rules = re.findall(r"^\s*\d+\.\s+\**(MUST NOT|MUST)\b", section, re.M)
    assert len(rules) >= 10, f"{path}: needs >= 10 numbered MUST / MUST NOT rules, found {len(rules)}"
    assert "MUST NOT" in rules and "MUST" in rules


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.parent.name)
def test_roles_table_and_tasks(path):
    text = path.read_text(encoding="utf-8")
    roles = text.split("\n## Roles\n", 1)[1].split("\n## ", 1)[0]
    assert "| Role | Responsibility | May | Must not |" in roles
    assert len([l for l in roles.splitlines() if l.startswith("|")]) >= 4, "roles table needs at least 2 roles"
    tasks = text.split("\n## Tasks\n", 1)[1].split("\n## ", 1)[0]
    jobs = re.findall(r"^\s*\d+\.\s", tasks, re.M)
    assert len(jobs) >= 4, f"{path}: needs >= 4 numbered jobs"
    for word in ("Owner", "Output", "Evidence"):
        assert tasks.count(word) >= len(jobs), f"{path}: every job must state {word}"


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.parent.name)
def test_links_and_skills_resolve(path):
    text = path.read_text(encoding="utf-8")
    for target in re.findall(r"\]\((?!https?:|#|mailto:)([^)\s]+)\)", re.sub(r"```.*?```", "", text, flags=re.S)):
        assert (path.parent / target.split("#")[0]).exists(), f"{path}: broken link {target}"
    refs = text.split("\n## Skills and references used\n", 1)[1]
    skills = set(re.findall(r"skills/([a-z0-9-]+)/SKILL\.md", refs))
    assert skills, f"{path}: must link at least one skill"
    for s in skills:
        assert (ROOT / "skills" / s / "SKILL.md").is_file(), f"{path}: unknown skill {s}"


@pytest.mark.parametrize("path", FILES, ids=lambda p: p.parent.name)
def test_no_placeholders_or_overclaims(path):
    text = path.read_text(encoding="utf-8")
    assert not re.search(r"\bTODO\b|\bTBD\b|<[A-Za-z ]*>", re.sub(r"`[^`]*`", "", text)), f"{path}: placeholder text"
    assert not OVERCLAIMS.search(text), f"{path}: overclaiming wording"
    assert "/home/" not in text and "~/lab" not in text
