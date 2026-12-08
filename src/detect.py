import json
from collections import defaultdict
from datetime import datetime

FMT = "%Y-%m-%dT%H:%M:%SZ"

def load(path):
    with open(path, "r") as f:
        return [json.loads(line) for line in f if line.strip()]

def t(s):
    return datetime.strptime(s, FMT)

alerts = []

def alert(rule, severity, mitre, source, user, time, evidence):
    alerts.append({
        "id": f"ALERT-{len(alerts) + 1:02d}",
        "rule": rule,
        "severity": severity,
        "mitre": mitre,
        "source": source,
        "user": user,
        "time": time,
        "evidence": evidence,
    })

# ---------------- AWS CloudTrail rules ----------------
def aws_rules(events):
    # Rule 1: brute force (5+ failed console logins for one user)
    fails = defaultdict(list)
    for e in events:
        if e["eventName"] == "ConsoleLogin" and e.get("errorMessage"):
            fails[(e["userName"], e["sourceIPAddress"])].append(e)
    for (user, ip), lst in fails.items():
        if len(lst) >= 5:
            last_fail = lst[-1]["eventTime"]
            success = any(
                e["eventName"] == "ConsoleLogin" and not e.get("errorMessage")
                and e["userName"] == user and e["sourceIPAddress"] == ip
                and e["eventTime"] > last_fail
                for e in events
            )
            sev = "Critical" if success else "High"
            alert("Brute force login", sev, "T1110", "CloudTrail", user,
                  lst[0]["eventTime"],
                  f"{len(lst)} failed logins from {ip}"
                  + ("; a successful login followed" if success else ""))

    for e in events:
        name = e["eventName"]
        p = e.get("requestParameters", {})

        # Rule 2: admin policy attached
        if name in ("AttachUserPolicy", "AttachRolePolicy", "PutUserPolicy") \
                and "AdministratorAccess" in json.dumps(p):
            alert("Privilege escalation: admin policy attached", "Critical", "T1098",
                  "CloudTrail", e["userName"], e["eventTime"],
                  f"{e['userName']} attached AdministratorAccess to "
                  f"{p.get('userName', 'unknown')} from {e['sourceIPAddress']}")

        # Rule 3: bucket made public
        if name in ("PutBucketAcl", "PutBucketPolicy") and "AllUsers" in json.dumps(p):
            alert("Storage bucket made public", "Critical", "T1530",
                  "CloudTrail", e["userName"], e["eventTime"],
                  f"Bucket {p.get('bucketName')} granted to AllUsers")

        # Rule 4: MFA deactivated
        if name in ("DeactivateMFADevice", "DeleteVirtualMFADevice"):
            alert("MFA disabled", "High", "T1556.006",
                  "CloudTrail", e["userName"], e["eventTime"],
                  f"MFA removed for {p.get('userName', 'unknown')} by {e['userName']} "
                  f"from {e['sourceIPAddress']}")

        # Rule 5: logging stopped
        if name in ("StopLogging", "DeleteTrail", "UpdateTrail"):
            alert("Audit logging stopped", "Critical", "T1562.008",
                  "CloudTrail", e["userName"], e["eventTime"],
                  f"{name} on trail {p.get('name')} by {e['userName']}")

# ---------------- Azure sign-in rules ----------------
def azure_rules(events):
    # Rule 6: impossible travel (country change within 60 minutes)
    by_user = defaultdict(list)
    for e in events:
        by_user[e["userPrincipalName"]].append(e)
    for user, lst in by_user.items():
        lst.sort(key=lambda e: e["time"])
        for prev, cur in zip(lst, lst[1:]):
            gap = (t(cur["time"]) - t(prev["time"])).total_seconds() / 60
            if prev["country"] != cur["country"] and gap <= 60 \
                    and prev["result"] == "success" and cur["result"] == "success":
                alert("Impossible travel", "High", "T1078", "Azure sign-in", user,
                      cur["time"],
                      f"Signed in from {prev['country']} then {cur['country']} "
                      f"{int(gap)} minutes apart")
                break  # one alert per user

    # Rule 7: password spray (one IP, failures against 4+ users)
    by_ip = defaultdict(set)
    first = {}
    for e in events:
        if e["result"] == "failure":
            by_ip[e["ipAddress"]].add(e["userPrincipalName"])
            first.setdefault(e["ipAddress"], e["time"])
    for ip, users in by_ip.items():
        if len(users) >= 4:
            alert("Password spray", "High", "T1110.003", "Azure sign-in",
                  f"{len(users)} accounts", first[ip],
                  f"{len(users)} different accounts failed login from {ip}")

if __name__ == "__main__":
    aws_rules(load("logs/cloudtrail.jsonl"))
    azure_rules(load("logs/azure_signin.jsonl"))

    with open("results/alerts.json", "w") as f:
        json.dump(alerts, f, indent=2)

    print(f"{len(alerts)} alerts raised\n")
    for a in alerts:
        print(f"[{a['severity']}] {a['id']} {a['rule']}")
        print(f"   user: {a['user']} | time: {a['time']} | MITRE: {a['mitre']}")
        print(f"   evidence: {a['evidence']}\n")