from datetime import timedelta
from ipaddress import ip_address, ip_network
from math import asin, cos, radians, sin, sqrt
import random
from generator.generate_logs import APPS_CLIENTS, BROWSER, generate, normal_signins, user_ip

DOC_NETWORKS = [ip_network("192.0.2.0/24"), ip_network("198.51.100.0/24"), ip_network("203.0.113.0/24")]


def floor_15min(dt):
    """Return the datetime rounded down to the nearest 15-minute interval."""
    return dt - timedelta(minutes=dt.minute % 15, seconds=dt.second, microseconds=dt.microsecond)
        

def distance_km(loc1, loc2):
    """Great-circle (haversine) distance between two LocationDetails, in km."""
    lat1 = radians(loc1["geoCoordinates"]["latitude"])
    lon1 = radians(loc1["geoCoordinates"]["longitude"])
    lat2 = radians(loc2["geoCoordinates"]["latitude"])
    lon2 = radians(loc2["geoCoordinates"]["longitude"])
    a = sin((lat2 - lat1) / 2) ** 2 + cos(lat1) * cos(lat2) * sin((lon2 - lon1) / 2) ** 2
    return 2 * 6371 * asin(sqrt(a))


def test_reproducibility():
    """Test that the generated logs are reproducible with the same seed."""
    rows1 = generate(seed=42)
    rows2 = generate(seed=42)
    assert rows1 == rows2


def test_different_seeds_give_different_data():
    """Test that the generated logs are not reproducible with different seeds."""
    rows1 = generate(seed=42)
    rows2 = generate(seed=43)
    assert rows1 != rows2


def test_all_upns_use_fictitious_domain():
    """Test that all generated Upns use the fictitious domain @lumea.example."""
    rows = generate(seed=42)["signins"]
    upns = [row["UserPrincipalName"] for row in rows]
    for upn in upns:
        assert upn.endswith("@lumea.example"), f"UPN {upn} is not in the expected format."


def test_all_ips_are_rfc5737():
    """Test that all generated IP addresses are in the RFC 5737 reserved ranges."""
    rows = generate(seed=42)["signins"]
    IP_addresses = [row["IPAddress"] for row in rows]
    for ip in IP_addresses:
        condition = any(ip_address(ip) in network for network in DOC_NETWORKS)
        assert condition, f"IP address {ip} is not in the expected network ranges."


def test_each_failure_is_followed_by_success():
    """ Test that each failed sign-in is followed by a successful sign-in within 1 minute for the same user and IP."""
    rows = normal_signins(random.Random(42))
    successes = [row for row in rows if row["ResultType"] == "0"]
    failures =  [row for row in rows if row["ResultType"] == "50126"]
    for fail in failures:
        found = any(
            s["UserPrincipalName"] == fail["UserPrincipalName"] and
            s["IPAddress"] == fail["IPAddress"] and
            timedelta(0) < s["TimeGenerated"] - fail["TimeGenerated"] <=
            timedelta(minutes=1) for s in successes)
        assert found, f"Failed sign-in for {fail['UserPrincipalName']} at {fail['TimeGenerated']} is not followed by a successful sign-in within 1 minute."


def test_valid_app_client():
    """Test that each generated sign-in has a valid app and client combination."""
    rows = normal_signins(random.Random(42))
    for row in rows:
        app = row["AppDisplayName"]
        client = row["ClientAppUsed"]
        assert app in APPS_CLIENTS, f"App {app} is not in the expected list of apps."
        assert client in APPS_CLIENTS[app], f"Client {client} is not valid for app {app}."


def test_one_browser_user_agent_per_user():
    """Test that each user uses only one browser user agent throughout the generated logs."""
    rows = normal_signins(random.Random(42))
    user_agents = {}
    for row in rows:
        upn = row["UserPrincipalName"]
        ua = row["UserAgent"]
        if row["ClientAppUsed"] != BROWSER:
            continue
        if upn not in user_agents:
            user_agents[upn] = ua
        else:
            assert user_agents[upn] == ua, f"User {upn} has multiple user agents: {user_agents[upn]} and {ua}."


def test_r01_password_spray_is_present():
    """Test that the password spray attack (R01) is present in the generated logs."""
    data = generate(seed=42)
    spray_ip = data["ground_truth"]["R01"][0]["IPAddress"]
    
    rows = data["signins"]
    spray_attempts = [row for row in rows if row["IPAddress"] == spray_ip and row["ResultType"] == "50126"]
    
    accounts = set(row["UserPrincipalName"] for row in spray_attempts)
    assert len(accounts) >= 10, f"Expected at least 10 accounts to be targeted by the password spray attack, but found {len(accounts)}."


    bins = {floor_15min(row["TimeGenerated"]) for row in spray_attempts}
    assert len(bins) == 1, f"Expected all spray attempts to be in the same 15-minute bin, but found {len(bins)} bins."


def test_only_spray_ip_reaches_r01_threshold():
    """No IP other than the R01 spray IP fails on >= 10 accounts in one 15-min bin."""
    data = generate(seed=42)
    spray_ip = data["ground_truth"]["R01"][0]["IPAddress"]

    accounts_by_ip_bin = {}
    for row in data["signins"]:
        if row["ResultType"] != "50126":
            continue
        key = (row["IPAddress"], floor_15min(row["TimeGenerated"]))
        accounts_by_ip_bin.setdefault(key, set()).add(row["UserPrincipalName"])

    triggering_ips = {ip for (ip, _), accounts in accounts_by_ip_bin.items()
                      if len(accounts) >= 10}
    assert triggering_ips == {spray_ip}, f"R01 would trigger on {triggering_ips}"

def test_r02_brute_force_is_present():
    """R02: >= 10 failures on one account from one IP, then a success, within 1 h."""
    data = generate(seed=42)
    truth = data["ground_truth"]["R02"][0]
    upn, ip = truth["UserPrincipalName"], truth["IPAddress"]

    pair_rows = [r for r in data["signins"]
                 if r["UserPrincipalName"] == upn and r["IPAddress"] == ip]
    failures = [r["TimeGenerated"] for r in pair_rows if r["ResultType"] == "50126"]
    successes = [r["TimeGenerated"] for r in pair_rows if r["ResultType"] == "0"]

    assert len(failures) >= 10, f"Only {len(failures)} failures for {upn} from {ip}"
    assert any(s > max(failures) for s in successes), "No success after the last failure"
    assert max(successes) - min(failures) <= timedelta(hours=1), "Attack spans more than 1 h"

def test_only_brute_force_reaches_r02_threshold():
    """Only the R02 (account, IP) pair has >= 10 failures AND a success."""
    data = generate(seed=42)
    truth = data["ground_truth"]["R02"][0]
    expected = (truth["UserPrincipalName"], truth["IPAddress"])

    failures_by_pair = {}
    success_pairs = set()
    for row in data["signins"]:
        pair = (row["UserPrincipalName"], row["IPAddress"])
        if row["ResultType"] == "50126":
            failures_by_pair[pair] = failures_by_pair.get(pair, 0) + 1
        elif row["ResultType"] == "0":
            success_pairs.add(pair)

    triggering = {pair for pair, n in failures_by_pair.items()
                  if n >= 10 and pair in success_pairs}
    assert triggering == {expected}, f"R02 would trigger on {triggering}"

MAX_SPEED_KMH = 900


def travel_speeds(successes):
    """Yield (previous, current, speed in km/h) for each pair of consecutive sign-ins.

    Python mirror of the R03 rule: sort by time, compare each sign-in with the
    previous one (KQL prev()), speed = distance / elapsed time.
    """
    ordered = sorted(successes, key=lambda r: r["TimeGenerated"])
    for prev, cur in zip(ordered, ordered[1:]):
        hours = (cur["TimeGenerated"] - prev["TimeGenerated"]).total_seconds() / 3600
        if hours == 0:
            continue  # same timestamp: no speed can be computed
        speed = distance_km(prev["LocationDetails"], cur["LocationDetails"]) / hours
        yield prev, cur, speed


def test_r03_impossible_travel_is_present():
    """R03: the target user has two consecutive successes faster than 900 km/h."""
    data = generate(seed=42)
    upn = data["ground_truth"]["R03"][0]["UserPrincipalName"]
    successes = [r for r in data["signins"]
                 if r["UserPrincipalName"] == upn and r["ResultType"] == "0"]

    speeds = [speed for _, _, speed in travel_speeds(successes)]
    assert any(s > MAX_SPEED_KMH for s in speeds), (
        f"No impossible travel for {upn}: max speed {max(speeds):.0f} km/h")


def test_only_r03_user_exceeds_900kmh():
    """No user other than the R03 target ever travels faster than 900 km/h."""
    data = generate(seed=42)
    expected = data["ground_truth"]["R03"][0]["UserPrincipalName"]

    successes_by_user = {}
    for row in data["signins"]:
        if row["ResultType"] == "0":
            successes_by_user.setdefault(row["UserPrincipalName"], []).append(row)

    triggering = {upn for upn, rows in successes_by_user.items()
                  if any(speed > MAX_SPEED_KMH for _, _, speed in travel_speeds(rows))}
    assert triggering == {expected}, f"R03 would trigger on {triggering}"


def test_r03_trap_legit_travel_is_present():
    """Trap: user18 goes Paris -> Lyon at a possible speed (must NOT trigger R03)."""
    data = generate(seed=42)
    successes = [r for r in data["signins"]
                 if r["UserPrincipalName"] == "user18@lumea.example"
                 and r["ResultType"] == "0"]

    legit_trips = [
        (prev, cur, speed) for prev, cur, speed in travel_speeds(successes)
        if prev["LocationDetails"]["city"] == "Paris"
        and cur["LocationDetails"]["city"] == "Lyon"
    ]
    assert legit_trips, "Trap missing: no Paris -> Lyon trip for user18"
    for _, _, speed in legit_trips:
        assert 0 < speed < MAX_SPEED_KMH, f"Paris -> Lyon at {speed:.0f} km/h"


MFA_DENIAL_THRESHOLD = 8
MFA_WINDOW = timedelta(minutes=20)


def test_r04_mfa_fatigue_is_present():
    """R04: >= 8 MFA denials (500121) within 20 min, then a success."""
    data = generate(seed=42)
    upn = data["ground_truth"]["R04"][0]["UserPrincipalName"]
    user_rows = [r for r in data["signins"] if r["UserPrincipalName"] == upn]
    denials = [r["TimeGenerated"] for r in user_rows if r["ResultType"] == "500121"]
    successes = [r["TimeGenerated"] for r in user_rows if r["ResultType"] == "0"]

    assert len(denials) >= MFA_DENIAL_THRESHOLD, f"Only {len(denials)} MFA denials for {upn}"
    assert max(denials) - min(denials) <= MFA_WINDOW, "Denials span more than 20 min"
    assert any(s > max(denials) for s in successes), "No success after the last denial"


def test_only_r04_user_reaches_threshold():
    """Only the R04 user has >= 8 MFA denials AND a success."""
    data = generate(seed=42)
    expected = data["ground_truth"]["R04"][0]["UserPrincipalName"]

    denials_by_user = {}
    users_with_success = set()
    for row in data["signins"]:
        upn = row["UserPrincipalName"]
        if row["ResultType"] == "500121":
            denials_by_user[upn] = denials_by_user.get(upn, 0) + 1
        elif row["ResultType"] == "0":
            users_with_success.add(upn)

    triggering = {upn for upn, n in denials_by_user.items()
                  if n >= MFA_DENIAL_THRESHOLD and upn in users_with_success}
    assert triggering == {expected}, f"R04 would trigger on {triggering}"


def test_r04_trap_single_mfa_denial_is_present():
    """Trap: user30 denies MFA once (below threshold) - must NOT trigger R04."""
    data = generate(seed=42)
    denials = [r for r in data["signins"]
               if r["UserPrincipalName"] == "user30@lumea.example"
               and r["ResultType"] == "500121"]
    assert denials, "Trap missing: no MFA denial for user30"
    assert len(denials) < MFA_DENIAL_THRESHOLD, f"user30 has {len(denials)} denials"


# R05: the rule's list of privileged roles (mirror of the KQL rule).
# Helpdesk Administrator is deliberately NOT in it.
PRIVILEGED_ROLES = {"Global Administrator", "Privileged Role Administrator",
                    "Security Administrator", "Privileged Authentication Administrator"}


def role_additions(audits):
    """Yield (initiator, role, target) for each 'Add member to role' event.

    Python mirror of the R05 rule: filter on OperationName, expand
    TargetResources then modifiedProperties (KQL mv-expand), keep the
    Role.DisplayName property and strip the escaped quotes from newValue.
    """
    for event in audits:
        if event["OperationName"] != "Add member to role":
            continue
        initiator = event["InitiatedBy"]["user"]["userPrincipalName"]
        for target in event["TargetResources"]:
            for prop in target["modifiedProperties"]:
                if prop["displayName"] == "Role.DisplayName":
                    role = prop["newValue"].strip('"')
                    yield initiator, role, target["userPrincipalName"]


def test_r05_privileged_role_is_present():
    """R05: the compromised admin adds someone to Global Administrator."""
    data = generate(seed=42)
    truth = data["ground_truth"]["R05"][0]
    additions = {(init, role) for init, role, _ in role_additions(data["audits"])}
    assert (truth["InitiatedBy"], truth["RoleName"]) in additions, (
        f"No {truth['RoleName']} addition by {truth['InitiatedBy']}")


def test_only_r05_privileged_role_additions():
    """Only the ground-truth addition targets a privileged role."""
    data = generate(seed=42)
    expected = {(t["InitiatedBy"], t["RoleName"]) for t in data["ground_truth"]["R05"]}
    triggering = {(init, role) for init, role, _ in role_additions(data["audits"])
                  if role in PRIVILEGED_ROLES}
    assert triggering == expected, f"R05 would trigger on {triggering}"


def test_r05_trap_helpdesk_is_present():
    """Trap: a legit Helpdesk Administrator addition exists and is NOT privileged."""
    data = generate(seed=42)
    roles = {role for _, role, _ in role_additions(data["audits"])}
    assert "Helpdesk Administrator" in roles, "Trap missing: no Helpdesk addition"
    assert "Helpdesk Administrator" not in PRIVILEGED_ROLES


def test_audits_use_fictitious_data():
    """AuditLogs too: every UPN is @lumea.example and every IP is RFC 5737."""
    for event in generate(seed=42)["audits"]:
        initiator = event["InitiatedBy"]["user"]
        assert initiator["userPrincipalName"].endswith("@lumea.example")
        assert any(ip_address(initiator["ipAddress"]) in net for net in DOC_NETWORKS)
        for target in event["TargetResources"]:
            assert target["userPrincipalName"].endswith("@lumea.example")


def test_r01_r02_trap_clumsy_user_is_present():
    """Trap: user03 fails a few times (< 10) from his own IP, then succeeds.

    Same shape as R02 but below threshold: must trigger neither R01 nor R02
    (proven by the two test_only_*_r01/r02 tests).
    """
    data = generate(seed=42)
    upn = "user03@lumea.example"
    ip = user_ip(upn)
    own_ip_rows = [r for r in data["signins"]
                   if r["UserPrincipalName"] == upn and r["IPAddress"] == ip]
    failures = [r["TimeGenerated"] for r in own_ip_rows if r["ResultType"] == "50126"]
    successes = [r["TimeGenerated"] for r in own_ip_rows if r["ResultType"] == "0"]

    assert 0 < len(failures) < 10, f"user03 has {len(failures)} failures from {ip}"
    assert any(s > max(failures) for s in successes), "No success after the failures"
