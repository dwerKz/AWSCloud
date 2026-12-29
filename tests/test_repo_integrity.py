"""Validates repository structure, JSON detection patterns, and zero leaked secrets."""

import json
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

# Local-only folders: provider binaries, virtualenvs and raw scan output.
SKIP_DIRS = {".git", ".terraform", ".venv", "venv", "__pycache__", ".pytest_cache", "raw"}


def repo_files(pattern: str = "*"):
    for path in REPO_ROOT.rglob(pattern):
        if path.is_file() and not SKIP_DIRS.intersection(path.relative_to(REPO_ROOT).parts):
            yield path


REQUIRED_SCENARIOS = [
    "s3-public-exposure",
    "iam-privilege-escalation",
    "suspicious-api-activity",
    "exposed-credentials",
    "security-group-misconfiguration",
    "suspicious-resource-creation",
    "logging-tampering",
    "unusual-access-patterns",
]

REQUIRED_SCENARIO_SECTIONS = [
    "## Description",
    "## Security Objective",
    "## Required Infrastructure",
    "## Expected AWS Events",
    "## Detection Mechanism",
    "## Investigation",
    "## Remediation Procedure",
    "## Validation & Cleanup",
    "## MITRE ATT&CK Mapping",
    "## Screenshots / Evidence",
]


def test_all_scenarios_have_required_sections():
    for slug in REQUIRED_SCENARIOS:
        readme = REPO_ROOT / "scenarios" / slug / "README.md"
        assert readme.exists(), f"Missing scenario README: {slug}"
        text = readme.read_text(encoding="utf-8")
        for sec in REQUIRED_SCENARIO_SECTIONS:
            assert sec in text, f"Missing section '{sec}' in {slug}"


def test_all_ten_detection_rules_and_valid_json():
    pattern_files = sorted((REPO_ROOT / "detection-rules" / "patterns").glob("*.json"))
    assert len(pattern_files) == 10
    for pf in pattern_files:
        data = json.loads(pf.read_text(encoding="utf-8"))
        assert isinstance(data, dict)
        md = REPO_ROOT / "detection-rules" / (pf.stem + ".md")
        assert md.exists(), f"Missing rule markdown for {pf.stem}"


def test_no_hardcoded_aws_access_keys():
    # Pattern matches real AWS access key prefixes (AKIA / ASIA) followed by 16 uppercase alphanumerics
    key_re = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
    for path in repo_files():
        if path.suffix in {".pyc", ".tfstate", ".tfplan", ".zip"}:
            continue
        content = path.read_text(encoding="utf-8", errors="ignore")
        assert not key_re.search(content), f"Potential hardcoded AWS key in {path}"


def test_github_actions_are_pinned_to_commit_sha():
    for wf in (REPO_ROOT / ".github" / "workflows").glob("*.yml"):
        for ref in re.findall(r"^\s*(?:- )?uses:\s*(\S+)", wf.read_text(encoding="utf-8"), re.M):
            assert re.search(r"@[0-9a-f]{40}$", ref), f"{wf.name}: {ref} is not pinned to a commit"


def test_readme_images_and_local_links_exist():
    for doc in repo_files("*.md"):
        text = doc.read_text(encoding="utf-8")
        for target in re.findall(r"\]\(([^)#]+)(?:#[^)]*)?\)|src=\"([^\"]+)\"", text):
            link = target[0] or target[1]
            if link.startswith(("http://", "https://", "mailto:")):
                continue
            assert (doc.parent / link).exists(), f"{doc.relative_to(REPO_ROOT)}: broken link {link}"

