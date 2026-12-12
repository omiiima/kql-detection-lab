# generator/generate_logs.py
import pathlib
import csv, json, random
from datetime import datetime, timedelta

ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"

START = datetime(2026, 11, 30)
DAYS = 14
USERS = [f"user{i:02d}@lumea.example" for i in range(1, 41)]
PARIS = {"countryOrRegion": "FR", "city": "Paris",
         "geoCoordinates": {"latitude": 48.85, "longitude": 2.35}}

SIGNIN_COLUMNS = ["TimeGenerated", "UserPrincipalName", "IPAddress",
                    "LocationDetails", "ResultType", "ResultDescription",
                    "AppDisplayName", "ClientAppUsed", "UserAgent"]

APPS = ["Office 365 Exchange Online", 
        "Microsoft Teams", 
        "Office 365 SharePoint Online", 
        "Microsoft Office", 
        "My Apps"]

def signin(t, upn, ip, loc, code="0", app="Office 365 Exchange Online", result_description=""):
    """Return one sign-in event as a dict."""
    return {
        "TimeGenerated": t,
        "UserPrincipalName": upn,
        "IPAddress": ip,
        "LocationDetails": loc,
        "ResultType": code,
        "ResultDescription": result_description,
        "AppDisplayName": app,
        "ClientAppUsed": "Browser",
        "UserAgent": "Mozilla/5.0"
    }

def normal_signins(rng):
    """Normal traffic: weekdays, 8am-7pm, one stable IP per employee."""
    rows = []
    for day in range(DAYS):
        d = START + timedelta(days=day)
        if d.weekday() >= 5:
            continue
        for i, upn in enumerate(USERS):
            ip = f"198.51.100.{i + 10}"
            for _ in range(rng.randint(2, 5)):
                seconds = rng.randint(8 * 3600, 19 * 3600)
                t = d + timedelta(seconds=seconds)
                app = rng.choice(APPS)
                if rng.random() < 0.03:
                    delay = rng.randint(5, 60)
                    rows.append(signin(t- timedelta(seconds=delay), upn, ip, PARIS, code='50126', result_description="Invalid username or password or Invalid on-premise username or password", app=app))
                rows.append(signin(t, upn, ip, PARIS, app=app))
    return rows

def generate(seed=42):
    """Build every sign-in, sorted by time. Writes nothing to disk."""
    rng = random.Random(seed)
    rows = normal_signins(rng)
    rows.sort(key = lambda r : r["TimeGenerated"])
    return rows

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


def main():
    rows = generate()
    write_csv(DATA_DIR / "SigninLogs.csv", SIGNIN_COLUMNS, rows)
    print(f"{len(rows)} sign-in events written to {DATA_DIR / 'SigninLogs.csv'}")


if __name__ == "__main__":
    main()