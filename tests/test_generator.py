from datetime import timedelta
from ipaddress import ip_address, ip_network
import random
from generator.generate_logs import APPS_CLIENTS, BROWSER, generate, normal_signins

DOC_NETWORKS = [ip_network("192.0.2.0/24"), ip_network("198.51.100.0/24"), ip_network("203.0.113.0/24")]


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