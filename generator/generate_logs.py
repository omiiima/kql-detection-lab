# generator/generate_logs.py
import pathlib
import csv, json, random
from datetime import datetime, timedelta

ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"

START = datetime(2026, 11, 30)
DAYS = 14
USERS = [f"user{i:02d}@lumea.example" for i in range(1, 41)] + ["it.admin@lumea.example"]
PARIS = {"countryOrRegion": "FR", "city": "Paris",
         "geoCoordinates": {"latitude": 48.85, "longitude": 2.35}}

SIGNIN_COLUMNS = ["TimeGenerated", "UserPrincipalName", "IPAddress",
                    "LocationDetails", "ResultType", "ResultDescription",
                    "AppDisplayName", "ClientAppUsed", "UserAgent"]

BROWSER = "Browser"
DESKTOP = "Mobile Apps and Desktop clients"

APPS_CLIENTS = {"Office 365 Exchange Online": [BROWSER, DESKTOP], 
        "Microsoft Teams": [BROWSER, DESKTOP],
        "Office 365 SharePoint Online": [BROWSER, DESKTOP],
        "Microsoft Office": [BROWSER, DESKTOP],
        "My Apps": [BROWSER],
        }

BROWSER_UAS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
]

DESKTOP_UA = "Microsoft Office/16.0"
ATTACKER_UA = "python-requests/2.32.3"

ERR_50126 = ("Invalid username or password or Invalid on-premise "
             "username or password")

ERR_500121 = "Authentication failed during strong authentication request."

AUDIT_COLUMNS = ["TimeGenerated", "OperationName", "Category", "Result",
                 "InitiatedBy", "TargetResources"]
IT_ADMIN = "it.admin@lumea.example"


def user_ip(upn):
    return f"198.51.100.{USERS.index(upn) +10}"

def signin(t, upn, ip, loc, code="0", app="Office 365 Exchange Online",
           result_description="", client=BROWSER, user_agent=BROWSER_UAS[0]):
    """Return one sign-in event as a dict."""
    return {
        "TimeGenerated": t,
        "UserPrincipalName": upn,
        "IPAddress": ip,
        "LocationDetails": loc,
        "ResultType": code,
        "ResultDescription": result_description,
        "AppDisplayName": app,
        "ClientAppUsed": client,
        "UserAgent": user_agent,
    }


def normal_signins(rng):
    """Normal traffic: weekdays, 8am-7pm, one stable IP and browser per employee."""
    rows = []
    # Each employee keeps the same browser for the whole period.
    user_browser = {upn: rng.choice(BROWSER_UAS) for upn in USERS}
    for day in range(DAYS):
        d = START + timedelta(days=day)
        if d.weekday() >= 5:
            continue
        for i, upn in enumerate(USERS):
            ip = user_ip(upn)
            for _ in range(rng.randint(2, 5)):
                seconds = rng.randint(8 * 3600, 19 * 3600)
                t = d + timedelta(seconds=seconds)
                app = rng.choice(list(APPS_CLIENTS))
                client = rng.choice(APPS_CLIENTS[app])
                ua = user_browser[upn] if client == BROWSER else DESKTOP_UA
                if rng.random() < 0.03:
                    # A typo: one failure a few seconds before the success.
                    delay = rng.randint(5, 60)
                    rows.append(signin(t - timedelta(seconds=delay), upn, ip,
                                       PARIS, code="50126", app=app,
                                       result_description=ERR_50126,
                                       client=client, user_agent=ua))
                rows.append(signin(t, upn, ip, PARIS, app=app,
                                   client=client, user_agent=ua))
    return rows

def generate(seed=42):
    """Build every sign-in, sorted by time. Writes nothing to disk."""
    rng = random.Random(seed)
    rows = normal_signins(rng)
    rows += attack_password_spray()
    rows += attack_brute_force()
    rows += attack_impossible_travel()
    rows += trap_legit_travel()
    rows += attack_mfa_fatigue()
    rows += trap_single_mfa_denial()
    rows += trap_clumsy_user()
    rows.sort(key = lambda r : r["TimeGenerated"])

    # Audits are drawn AFTER the sign-ins, so adding them does not change
    # the random sequence used for the sign-ins.
    audits = normal_audits(rng)
    audits += attack_privileged_role()
    audits += trap_helpdesk_role()
    audits.sort(key=lambda r: r["TimeGenerated"])

    ground_truth = {"R01": [{"IPAddress": "203.0.113.10"}],
                    "R02": [{"UserPrincipalName": "it.admin@lumea.example", "IPAddress": "203.0.113.20"}],
                    "R03": [{"UserPrincipalName": "user12@lumea.example"}],
                    "R04": [{"UserPrincipalName": "user25@lumea.example"}],
                    "R05": [{"InitiatedBy": IT_ADMIN, "RoleName": "Global Administrator"}]}
    return {"signins": rows, "audits": audits, "ground_truth": ground_truth}

def write_csv(path, columns, rows):
    """Write rows to a CSV file, formatting datetimes and dynamic columns."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=columns)
        writer.writeheader()
        for row in rows:
            out = dict(row)
            out["TimeGenerated"] = out["TimeGenerated"].strftime("%Y-%m-%dT%H:%M:%SZ")
            for key, value in out.items():
                if isinstance(value, (dict, list)):
                    out[key] = json.dumps(value)
            writer.writerow(out)


AMSTERDAM = {"countryOrRegion": "NL", "city": "Amsterdam",
             "geoCoordinates": {"latitude": 52.37, "longitude": 4.90}}
SINGAPORE = {"countryOrRegion": "SG", "city": "Singapore",
             "geoCoordinates": {"latitude": 1.35, "longitude": 103.82}}
LYON = {"countryOrRegion": "FR", "city": "Lyon",
        "geoCoordinates": {"latitude": 45.76, "longitude": 4.84}}
def attack_password_spray():
    """R01: one IP, 12 accounts, one 50126 each, inside one 15-min bin."""
    start = datetime(2026, 12, 3, 10, 2)
    victims = [f"user{i:02d}@lumea.example" for i in range(1, 13)]
    rows = []
    for k, upn in enumerate(victims):
        t = start + timedelta(seconds=35 * k)      # de 10 h 02 à 10 h 08
        rows.append(signin(t, upn, "203.0.113.10", AMSTERDAM, "50126"))
    return rows

def attack_brute_force():
    """R02: 15 failed signins on it.admin each 40seconds, followed by a success."""
    start = datetime(2026, 12, 8, 21, 10)
    admin_upn = "it.admin@lumea.example"
    rows = []
    for i in range(15):
        t = start + timedelta(seconds=40 * i) # each 40 seconds from 21h 10 to 21h 19
        rows.append(signin(t, admin_upn, "203.0.113.20", AMSTERDAM, "50126", user_agent=ATTACKER_UA, result_description=ERR_50126))

    rows.append(signin(start + timedelta(minutes=11), admin_upn, "203.0.113.20", AMSTERDAM, "0", user_agent=ATTACKER_UA ))
    
    return rows

def attack_impossible_travel():
    """R03:  impossible travel attack"""
    date_1 = datetime(2026, 12, 4, 14, 0)
    date_2 = datetime(2026, 12, 4, 14, 40)

    user12 = "user12@lumea.example"
    rows = []
    rows.append(signin(date_1, user12, user_ip(user12), PARIS, "0"))
    rows.append(signin(date_2, user12, "203.0.113.30", SINGAPORE, "0"))

    return rows


def trap_legit_travel():
    """P03: Legit travel trap"""
    date_1 = datetime(2026, 12, 5, 9, 0)
    date_2 = datetime(2026, 12, 5, 12, 0)

    user18 = "user18@lumea.example"
    rows = []
    rows.append(signin(date_1, user18, user_ip(user18), PARIS, "0"))
    rows.append(signin(date_2, user18, "192.0.2.18", LYON, "0"))

    return rows


def attack_mfa_fatigue():
    """R04: the attacker knows user25's password and spams MFA pushes.

    9 MFA denials (500121) every 100 s from 22:00 to 22:13:20, then the
    victim gives in: one success at 22:15, same IP. The attacker uses the
    real sign-in page, so a normal browser user agent (the default).
    """
    start = datetime(2026, 12, 7, 22, 0)   # Monday evening
    upn = "user25@lumea.example"
    ip = "203.0.113.40"
    rows = []
    for k in range(9):
        t = start + timedelta(seconds=100 * k)
        rows.append(signin(t, upn, ip, AMSTERDAM, code="500121",
                           result_description=ERR_500121))
    rows.append(signin(start + timedelta(minutes=15), upn, ip, AMSTERDAM))
    return rows


def trap_single_mfa_denial():
    """Trap R04: user30 denies one MFA prompt by mistake, then succeeds.

    Office hours, usual IP, Paris: must NOT trigger R04 (1 < 8 denials).
    """
    t = datetime(2026, 12, 2, 10, 30)      # Wednesday morning
    upn = "user30@lumea.example"
    return [
        signin(t, upn, user_ip(upn), PARIS, code="500121",
               result_description=ERR_500121),
        signin(t + timedelta(minutes=1), upn, user_ip(upn), PARIS),
    ]



def trap_clumsy_user():
    """Trap R01/R02: user03 mistypes the password 3 times, succeeds on the 4th try.

    Same shape as R02 (failures then success) but only 3 failures, one
    account, usual IP, usual browser (Edge, as in user03's normal traffic):
    must trigger neither R01 (1 account < 10) nor R02 (3 failures < 10).
    """
    upn = "user03@lumea.example"
    ip = user_ip(upn)
    ua = BROWSER_UAS[1]                       # user03's own browser (Edge)
    start = datetime(2026, 12, 10, 9, 0)      # Thursday morning
    rows = [signin(start + timedelta(seconds=25 * k), upn, ip, PARIS,
                   code="50126", result_description=ERR_50126, user_agent=ua)
            for k in range(3)]                # 09:00:00, 09:00:25, 09:00:50
    rows.append(signin(start + timedelta(seconds=80), upn, ip, PARIS,
                       user_agent=ua))        # success at 09:01:20
    return rows


def audit_event(t, operation, category, initiator, initiator_ip,
                target_upn, role=None):
    """Return one AuditLogs event as a dict (simplified Entra ID shape).

    InitiatedBy and TargetResources are nested dict/list: write_csv turns
    them into JSON, which Kusto reads as dynamic columns.
    """
    target = {"type": "User", "userPrincipalName": target_upn,
              "modifiedProperties": []}
    if role is not None:
        # In real logs the role name is a JSON string inside a string,
        # hence the escaped quotes (to be checked against real samples).
        target["modifiedProperties"].append(
            {"displayName": "Role.DisplayName",
             "oldValue": None,
             "newValue": json.dumps(role)})
    return {
        "TimeGenerated": t,
        "OperationName": operation,
        "Category": category,
        "Result": "success",
        "InitiatedBy": {"user": {"userPrincipalName": initiator,
                                 "ipAddress": initiator_ip}},
        "TargetResources": [target],
    }


def normal_audits(rng):
    """Admin noise: it.admin updates 1-2 user accounts per weekday, office hours."""
    rows = []
    for day in range(DAYS):
        d = START + timedelta(days=day)
        if d.weekday() >= 5:
            continue
        for _ in range(rng.randint(1, 2)):
            t = d + timedelta(seconds=rng.randint(9 * 3600, 18 * 3600))
            target = rng.choice(USERS[:-1])      # any employee except it.admin
            rows.append(audit_event(t, "Update user", "UserManagement",
                                    IT_ADMIN, user_ip(IT_ADMIN), target))
    return rows


def attack_privileged_role():
    """R05: with it.admin's stolen session (R02), the attacker creates a
    backdoor account and makes it Global Administrator, at night, from the
    R02 attacker IP. Persistence: T1136 then T1098.003.
    """
    ip = "203.0.113.20"                        # same IP as the R02 brute force
    backdoor = "svc.backup@lumea.example"
    return [
        audit_event(datetime(2026, 12, 9, 2, 5), "Add user", "UserManagement",
                    IT_ADMIN, ip, backdoor),
        audit_event(datetime(2026, 12, 9, 2, 13), "Add member to role",
                    "RoleManagement", IT_ADMIN, ip, backdoor,
                    role="Global Administrator"),
    ]


def trap_helpdesk_role():
    """Trap R05: same admin, legit role (Helpdesk Administrator), office hours,
    usual IP. Must NOT trigger R05: the role is not in the privileged list.
    """
    return [audit_event(datetime(2026, 12, 1, 11, 0), "Add member to role",
                        "RoleManagement", IT_ADMIN, user_ip(IT_ADMIN),
                        "user05@lumea.example", role="Helpdesk Administrator")]


def main():
    data = generate()
    write_csv(DATA_DIR / "SigninLogs.csv", SIGNIN_COLUMNS, data["signins"])
    write_csv(DATA_DIR / "AuditLogs.csv", AUDIT_COLUMNS, data["audits"])
    with open(DATA_DIR / "ground_truth.json", "w", encoding="utf-8") as f:
        json.dump(data["ground_truth"], f, indent=2)

    print(f"{len(data['signins'])} sign-in events written to {DATA_DIR / 'SigninLogs.csv'}")
    print(f"{len(data['audits'])} audit events written to {DATA_DIR / 'AuditLogs.csv'}")


if __name__ == "__main__":
    main()