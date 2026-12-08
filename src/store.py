import json
import sqlite3

def load(path):
    with open(path, "r") as f:
        return [json.loads(line) for line in f if line.strip()]

conn = sqlite3.connect("results/siem.db")
conn.executescript("""
DROP TABLE IF EXISTS events;
DROP TABLE IF EXISTS alerts;
CREATE TABLE events(source TEXT, time TEXT, user TEXT, ip TEXT,
                    action TEXT, result TEXT, country TEXT);
CREATE TABLE alerts(id TEXT, rule TEXT, severity TEXT, mitre TEXT,
                    source TEXT, user TEXT, time TEXT, evidence TEXT);
""")

for e in load("logs/cloudtrail.jsonl"):
    result = "failure" if e.get("errorMessage") else "success"
    conn.execute("INSERT INTO events VALUES (?,?,?,?,?,?,?)",
                 ("CloudTrail", e["eventTime"], e["userName"],
                  e["sourceIPAddress"], e["eventName"], result, ""))

for e in load("logs/azure_signin.jsonl"):
    conn.execute("INSERT INTO events VALUES (?,?,?,?,?,?,?)",
                 ("Azure", e["time"], e["userPrincipalName"],
                  e["ipAddress"], "SignIn", e["result"], e["country"]))

with open("results/alerts.json", "r") as f:
    for a in json.load(f):
        conn.execute("INSERT INTO alerts VALUES (?,?,?,?,?,?,?,?)",
                     (a["id"], a["rule"], a["severity"], a["mitre"],
                      a["source"], a["user"], a["time"], a["evidence"]))

conn.commit()
n_events = conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
n_alerts = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
print(f"Stored {n_events} events and {n_alerts} alerts in results/siem.db")