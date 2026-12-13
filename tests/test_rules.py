"""Run every rule's KQL query in the Kusto emulator and compare it with the ground truth.

The emulator only runs in CI (job test-rules), so these tests are skipped
unless the KUSTO_URL environment variable is set.
"""
import csv
import json
import os
import urllib.error
import urllib.request
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
KUSTO_URL = os.environ.get("KUSTO_URL")
CONTAINER_DIR = "/kustodata"          # host folder mounted in the emulator container
DATABASE = "DetectionLab"
TABLES = ["SigninLogs", "AuditLogs"]
RULE_FILES = sorted((ROOT / "rules").glob("*.yaml"))
GROUND_TRUTH = json.loads((ROOT / "data" / "ground_truth.json").read_text())

pytestmark = pytest.mark.skipif(
    not KUSTO_URL, reason="KUSTO_URL not set: the Kusto emulator only runs in CI")


def kusto(endpoint, csl, db=DATABASE):
    """Send a command (endpoint='mgmt') or a query (endpoint='query') to the
    REST API v1 and return the rows of the first result table as dicts."""
    body = {"csl": csl}
    if db:
        body["db"] = db
    request = urllib.request.Request(
        f"{KUSTO_URL}/v1/rest/{endpoint}",
        data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json"},
        method="POST")
    try:
        with urllib.request.urlopen(request, timeout=120) as response:
            result = json.loads(response.read())
    except urllib.error.HTTPError as error:
        raise AssertionError(
            f"Kusto rejected:\n{csl}\n{error.read().decode(errors='replace')}") from None

    table = result["Tables"][0]
    columns = [column["ColumnName"] for column in table["Columns"]]
    return [dict(zip(columns, row)) for row in table["Rows"]]


def csv_row_count(table):
    with open(ROOT / "data" / f"{table}.csv", newline="", encoding="utf-8") as file:
        return sum(1 for _ in csv.reader(file)) - 1      # minus the header


@pytest.fixture(scope="module", autouse=True)
def database():
    """Create the database and tables, then ingest the CSVs, once for the module."""
    kusto("mgmt",
          f".create database {DATABASE} persist "
          f'(@"{CONTAINER_DIR}/dbs/{DATABASE}/md", @"{CONTAINER_DIR}/dbs/{DATABASE}/data")',
          db=None)

    # Same file as for the ADX cluster: one command per block, blocks separated by a blank line
    commands = (ROOT / "kusto" / "create_tables.kql").read_text().split("\n\n")
    for command in commands:
        if command.strip():
            kusto("mgmt", command.strip())

    for table in TABLES:
        kusto("mgmt",
              f'.ingest into table {table} (@"{CONTAINER_DIR}/{table}.csv") '
              f'with (format="csv", ignoreFirstRecord=true)')


@pytest.mark.parametrize("table", TABLES)
def test_all_rows_ingested(table):
    rows = kusto("query", f"{table} | count")
    assert rows[0]["Count"] == csv_row_count(table)


@pytest.mark.parametrize("rule_file", RULE_FILES, ids=lambda path: path.stem)
def test_rule_matches_ground_truth(rule_file):
    rule_id = rule_file.stem.split("_")[0]          # "R01_password_spray" -> "R01"
    expected = GROUND_TRUTH[rule_id]
    keys = list(expected[0])                        # columns the ground truth checks

    query = yaml.safe_load(rule_file.read_text())["query"]
    rows = kusto("query", query)

    triggered = {tuple(str(row[key]) for key in keys) for row in rows}
    wanted = {tuple(str(entry[key]) for key in keys) for entry in expected}
    assert triggered == wanted, (
        f"{rule_id}: missed {wanted - triggered}, false positives {triggered - wanted}")
