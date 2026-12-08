import argparse
import sqlite3

p = argparse.ArgumentParser(description="Search stored events")
p.add_argument("--user")
p.add_argument("--ip")
p.add_argument("--action")
p.add_argument("--result")
p.add_argument("--limit", type=int, default=50)
args = p.parse_args()

query = "SELECT time, source, user, ip, action, result FROM events WHERE 1=1"
params = []
for col in ("user", "ip", "action", "result"):
    value = getattr(args, col)
    if value:
        query += f" AND {col} LIKE ?"
        params.append(f"%{value}%")
query += " ORDER BY time LIMIT ?"
params.append(args.limit)

conn = sqlite3.connect("results/siem.db")
rows = conn.execute(query, params).fetchall()
for r in rows:
    print(" | ".join(str(x) for x in r))
print(f"\n{len(rows)} events")