# KQL Detection Lab

![CI](https://github.com/omiiima/kql-detection-lab/actions/workflows/ci.yml/badge.svg)

Detection-as-code for Microsoft Entra ID sign-in and audit logs. Five detection rules are written in KQL, using the Microsoft Sentinel analytic-rule YAML format and mapped to MITRE ATT&CK. They are tested automatically against a synthetic dataset in which five attacks and several false-positive traps are hidden.

> All data is fictitious. The company is "Lumea" (`lumea.example`), and every IP address comes from the RFC 5737 documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`).

## Why this project

A detection rule is code, so it deserves the same treatment as code: version control, review and automated tests. This lab answers three questions for every rule:

1. **Is it well-formed?** The YAML is valid, the fields are complete and the MITRE IDs are correct.
2. **Does it catch the attack?** It finds the malicious activity hidden in the logs.
3. **Does it stay quiet on legitimate activity?** It does not fire on the traps placed just below its threshold.

Questions 2 and 3 are answered by running the real KQL queries in the Kusto emulator in CI and comparing the results with a ground-truth file.

## How it works

```
generator/generate_logs.py  ──►  data/SigninLogs.csv
   (seeded, reproducible)        data/AuditLogs.csv
                                 data/ground_truth.json   (expected alerts per rule)
                                          │
rules/R0x_*.yaml  ── KQL query ───────────┤
                                          ▼
                     Kusto emulator (Docker, in GitHub Actions)
                     ingest CSVs → run each query → compare with ground truth
```

- **Generator**: Python with no dependencies, seeded with `random.Random(seed)` so every run produces the same data. It simulates 14 days (2026-11-30 to 2026-12-13) of activity for 41 accounts. The result is 1,540 sign-in events and 18 audit events: normal weekday traffic, occasional typos, attacks and traps.
- **Ground truth**: for each rule, the entities it must return, using the same column names the KQL query projects.
- **Rules**: one YAML file per rule, using the field layout of Microsoft Sentinel scheduled analytic rules (query, frequency, tactics, techniques, entity mappings).

## Detection rules

| ID | Rule | Table | Logic | MITRE ATT&CK | Severity |
|----|------|-------|-------|--------------|----------|
| R01 | [Password spray](rules/R01_password_spray.yaml) | SigninLogs | One IP gets error `50126` (invalid password) on ≥ 10 distinct accounts in a 15-minute window | T1110.003 | Medium |
| R02 | [Brute force then success](rules/R02_brute_force_then_success.yaml) | SigninLogs | ≥ 10 `50126` failures on one account from one IP, then a success from the same IP within 30 min | T1110.001, T1078 | High |
| R03 | [Impossible travel](rules/R03_impossible_travel.yaml) | SigninLogs | Two consecutive successful sign-ins of one account imply a speed above 900 km/h | T1078 | Medium |
| R04 | [MFA fatigue](rules/R04_mfa_fatigue.yaml) | SigninLogs | ≥ 8 `500121` (MFA denied) on one account from one IP, then a success from the same IP within 30 min | T1621 | High |
| R05 | [Privileged role assignment](rules/R05_add_privileged_role.yaml) | AuditLogs | `Add member to role` where the role is a privileged Entra ID role (Global Administrator…) | T1098.003 | High |

None of the queries uses `ago()`. They work on whatever time range they are given, so the same query runs unchanged on historical test data, in the emulator and on a scheduled rule.

## Hidden attacks and traps

Each attack is paired with a trap: legitimate activity that looks similar and stays just below the rule's threshold. A rule only passes if it catches the attack **and** ignores the trap.

| Rule | Attack (must fire) | Trap (must stay quiet) |
|------|--------------------|------------------------|
| R01 | 2026-12-03 10:02: `203.0.113.10` tries one password on 12 accounts in about 6 minutes | `user03` mistypes their password 3 times, then signs in |
| R02 | 2026-12-08 21:10: 15 failures on `it.admin` from `203.0.113.20`, then a successful sign-in | Same `user03` typos: 3 failures, below the threshold of 10 |
| R03 | 2026-12-04: `user12` signs in from Paris at 14:00, then from Singapore at 14:40 (10,729 km, ≈ 16,000 km/h) | `user18` goes from Paris to Lyon in 3 hours (391 km, ≈ 130 km/h) |
| R04 | 2026-12-07 22:00: `user25` denies 9 MFA prompts from `203.0.113.40`, then approves one | `user30` denies a single prompt, then signs in |
| R05 | 2026-12-09 02:05: a new account `svc.backup` is created, then added to **Global Administrator** 8 minutes later | `it.admin` adds `user05` to **Helpdesk Administrator** during business hours |

R02 and R05 tell one story. The IP that brute-forced `it.admin` at 21:10 (`203.0.113.20`) is the same IP that, five hours later, uses that account to create a backdoor account with Global Administrator rights. This is credential access followed by persistence.

## Continuous integration

[`.github/workflows/ci.yml`](.github/workflows/ci.yml) runs three jobs on every push and pull request:

| Job | What it checks |
|-----|----------------|
| `validate-rules` | [`scripts/validate_rules.py`](scripts/validate_rules.py): each YAML parses, required fields are present, `id` is a unique UUID, severity, tactics, technique format (`T1234` / `T1234.567`) and durations are valid, and the query does not use `ago()` |
| `test-generator` | [`tests/test_generator.py`](tests/test_generator.py): reproducibility, fictitious domain and RFC 5737 IPs, every attack and trap is present, and Python re-implementations of each rule fire only on the expected entities. Also checks that the committed CSVs match the generator output (`git diff --exit-code`) |
| `test-rules` | [`tests/test_rules.py`](tests/test_rules.py): starts the Kusto emulator in Docker, creates the tables from [`kusto/create_tables.kql`](kusto/create_tables.kql), ingests the CSVs, checks row counts, runs each rule's KQL query and compares the result with `ground_truth.json` (missed detections **and** false positives fail the test) |

Supply-chain hygiene:
- GitHub Actions are pinned to full commit SHAs;
- the Docker image is pinned to a digest;
- the workflow token is read-only (`permissions: contents: read`);
- checkout does not persist credentials;
- Dependabot proposes updates for pip packages and Actions (the emulator digest is updated by hand).

## Run it locally

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

python generator/generate_logs.py     # regenerate data/
python scripts/validate_rules.py      # lint the rules
pytest                                # generator tests (emulator tests are skipped)
```

`tests/test_rules.py` runs only when `KUSTO_URL` points to a Kusto emulator. The image is large (about 1.3 GB compressed), so in this project it runs only in CI. To run it yourself, see the `test-rules` job for the `docker run` command.

The queries were also run by hand on a free Azure Data Explorer cluster. The tables were created with `kusto/create_tables.kql` and the two CSVs were ingested through the *Get data* wizard.

<!-- Screenshots: add images in docs/ and reference them here, e.g.
![R03 in Azure Data Explorer](docs/r03_adx.png)
-->

## Repository layout

```
.github/workflows/ci.yml     CI pipeline (3 jobs)
data/                        generated logs + ground_truth.json
generator/generate_logs.py   synthetic log generator
kusto/create_tables.kql      table schemas (ADX and emulator)
rules/                       5 detection rules (Sentinel analytic-rule YAML)
scripts/validate_rules.py    rule linter
tests/                       generator tests and emulator tests
```

## Limitations

This is a lab, not a production detection pipeline:

- **Simplified schemas.** `SigninLogs` and `AuditLogs` keep only the columns the rules need.
- **Approximate field values.** The error codes (`0`, `50126`, `500121`) are real Entra ID codes. The application names, user agents, error descriptions and the exact shape of `TargetResources` / `modifiedProperties` are modelled on public documentation .
- **Not everything is simulated.** There are no account lockouts (`50053`), no Conditional Access, no service principals and no non-interactive sign-ins. An attacker who gets locked out or who spreads a spray over more than 15 minutes is not covered **for now**.
- **Not deployed to Microsoft Sentinel.** The rules follow the Sentinel YAML layout, but they were run on Azure Data Explorer and on the Kusto emulator, not in a Sentinel workspace. No playbooks or automated response are included.
- **Static thresholds.** The thresholds (10 accounts, 10 failures, 8 MFA denials, 900 km/h) are fixed. In production they would be tuned against the tenant's baseline, and R03 would need allow-lists for VPN and proxy exit IPs.
- **Python mirrors.** The generator tests re-implement each rule in Python. They show that the data contains what each rule should find. Proof that the KQL itself works comes from the emulator job.
