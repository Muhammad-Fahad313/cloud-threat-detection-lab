import json
import random
from datetime import datetime, timedelta

random.seed(7)
BASE = datetime(2026, 12, 1, 8, 0, 0)

def ts(minute):
    return (BASE + timedelta(minutes=minute)).strftime("%Y-%m-%dT%H:%M:%SZ")

# ---------- AWS CloudTrail-style events ----------
ct = []

def aws(minute, name, user, ip, error=None, params=None):
    ct.append({
        "eventTime": ts(minute),
        "eventName": name,
        "userName": user,
        "sourceIPAddress": ip,
        "awsRegion": "us-east-1",
        "errorMessage": error,
        "requestParameters": params or {},
    })

USER_IP = {"alice": "203.0.113.10", "bob": "203.0.113.11", "carol": "203.0.113.12"}

# Normal activity
for _ in range(60):
    u = random.choice(list(USER_IP))
    n = random.choice(["ListBuckets", "GetObject", "DescribeInstances", "ConsoleLogin"])
    aws(random.randint(0, 600), n, u, USER_IP[u])

# Attack 1: brute force on admin-user, then success
for i in range(8):
    aws(120 + i, "ConsoleLogin", "admin-user", "198.51.100.7", error="Failed authentication")
aws(129, "ConsoleLogin", "admin-user", "198.51.100.7")

# Attack 2: privilege escalation
aws(200, "AttachUserPolicy", "contractor-user", "198.51.100.20",
    params={"userName": "contractor-user",
            "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"})

# Attack 3: bucket made public
aws(250, "PutBucketAcl", "bob", "203.0.113.11",
    params={"bucketName": "lab-data-bucket", "grantee": "AllUsers"})

# Attack 4: MFA removed
aws(300, "DeactivateMFADevice", "contractor-user", "198.51.100.20",
    params={"userName": "admin-user"})

# Attack 5: logging stopped
aws(310, "StopLogging", "contractor-user", "198.51.100.20",
    params={"name": "main-trail"})

ct.sort(key=lambda e: e["eventTime"])
with open("logs/cloudtrail.jsonl", "w") as f:
    for e in ct:
        f.write(json.dumps(e) + "\n")

# ---------- Azure sign-in-style events ----------
az = []

def sign(minute, user, ip, country, result):
    az.append({
        "time": ts(minute),
        "userPrincipalName": f"{user}@acme.example",
        "ipAddress": ip,
        "country": country,
        "result": result,
    })

AZ_USERS = ["dave", "erin", "frank", "grace", "heidi", "ivan"]
for _ in range(40):
    sign(random.randint(0, 600), random.choice(AZ_USERS), "203.0.113.50", "PK", "success")

# Attack 6: impossible travel (Pakistan, then Russia 10 minutes later)
sign(300, "dave", "203.0.113.50", "PK", "success")
sign(310, "dave", "192.0.2.99", "RU", "success")

# Attack 7: password spray (one IP, many users, all failures)
for i, u in enumerate(AZ_USERS):
    sign(400 + i, u, "192.0.2.50", "NL", "failure")

az.sort(key=lambda e: e["time"])
with open("logs/azure_signin.jsonl", "w") as f:
    for e in az:
        f.write(json.dumps(e) + "\n")

print(f"Wrote {len(ct)} CloudTrail events and {len(az)} Azure sign-in events.")