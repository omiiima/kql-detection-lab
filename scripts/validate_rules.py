"""Validate the Sentinel analytic rules in rules/*.yaml.

Exit code 0 if every rule is valid, 1 otherwise (so the CI job fails).
"""
import re
import sys
import uuid
from pathlib import Path

import yaml

RULES_DIR = Path(__file__).resolve().parent.parent / "rules"

REQUIRED_FIELDS = [
    "id", "name", "description", "severity", "requiredDataConnectors",
    "queryFrequency", "queryPeriod", "triggerOperator", "triggerThreshold",
    "tactics", "relevantTechniques", "query", "entityMappings", "version", "kind",
]
SEVERITIES = {"Informational", "Low", "Medium", "High"}
TACTICS = {
    "Reconnaissance", "ResourceDevelopment", "InitialAccess", "Execution",
    "Persistence", "PrivilegeEscalation", "DefenseEvasion", "CredentialAccess",
    "Discovery", "LateralMovement", "Collection", "CommandAndControl",
    "Exfiltration", "Impact",
}
TECHNIQUE_PATTERN = re.compile(r"T\d{4}(\.\d{3})?")
DURATION_PATTERN = re.compile(r"\d+[mhd]")


def validate_rule(rule):
    """Return the list of errors found in one parsed rule (empty if valid)."""
    if not isinstance(rule, dict):
        return ["the file is not a YAML mapping"]

    errors = [f"missing field '{field}'" for field in REQUIRED_FIELDS
              if field not in rule]

    if "id" in rule:
        try:
            uuid.UUID(str(rule["id"]))
        except ValueError:
            errors.append(f"id '{rule['id']}' is not a valid UUID")

    if "severity" in rule and rule["severity"] not in SEVERITIES:
        errors.append(f"severity '{rule['severity']}' not in {sorted(SEVERITIES)}")

    for tactic in rule.get("tactics", []):
        if tactic not in TACTICS:
            errors.append(f"unknown tactic '{tactic}'")

    for technique in rule.get("relevantTechniques", []):
        if not TECHNIQUE_PATTERN.fullmatch(str(technique)):
            errors.append(f"technique '{technique}' does not match TXXXX or TXXXX.XXX")

    for field in ("queryFrequency", "queryPeriod"):
        if field in rule and not DURATION_PATTERN.fullmatch(str(rule[field])):
            errors.append(f"{field} '{rule[field]}' is not a duration like 1h or 1d")

    query = rule.get("query", "")
    if not str(query).strip():
        errors.append("query is empty")
    if "ago(" in str(query):
        errors.append("query uses ago(): rules must run on any time window")

    return errors


def main():
    rule_files = sorted(RULES_DIR.glob("*.yaml"))
    if not rule_files:
        print(f"No rule found in {RULES_DIR}")
        return 1

    failed = False
    seen_ids = {}
    for path in rule_files:
        try:
            rule = yaml.safe_load(path.read_text(encoding="utf-8"))
        except yaml.YAMLError as error:
            print(f"FAIL {path.name}: invalid YAML\n  {error}")
            failed = True
            continue

        errors = validate_rule(rule)

        rule_id = rule.get("id") if isinstance(rule, dict) else None
        if rule_id in seen_ids:
            errors.append(f"id already used by {seen_ids[rule_id]}")
        elif rule_id is not None:
            seen_ids[rule_id] = path.name

        if errors:
            failed = True
            print(f"FAIL {path.name}")
            for error in errors:
                print(f"  - {error}")
        else:
            print(f"OK   {path.name}")

    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
