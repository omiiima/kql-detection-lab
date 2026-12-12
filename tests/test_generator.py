from ipaddress import ip_address, ip_network
from generator.generate_logs import generate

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


def test_upn():
    rows = generate(seed=42)
    upns = [row["UserPrincipalName"] for row in rows]
    for upn in upns:
        assert upn.startswith("user") and upn.endswith("@lumea.example"), f"UPN {upn} is not in the expected format."


def test_ip_address_format():
    rows = generate(seed=42)
    IP_addresses = [row["IPAddress"] for row in rows]
    for ip in IP_addresses:
        condition = any(ip_address(ip) in network for network in DOC_NETWORKS)
        assert condition, f"IP address{ip} is not in the expected network ranges."
