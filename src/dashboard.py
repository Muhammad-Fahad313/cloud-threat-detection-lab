import html
import sqlite3

conn = sqlite3.connect("results/siem.db")

def rows(q):
    return conn.execute(q).fetchall()

def bars(data, color):
    top = max([v for _, v in data] or [1])
    out = []
    for label, value in data:
        width = int(value / top * 100)
        out.append(
            f'<div class="row"><span class="lab">{html.escape(str(label))}</span>'
            f'<div class="bar" style="width:{width}%;background:{color}"></div>'
            f'<span class="val">{value}</span></div>'
        )
    return "\n".join(out)

total_events = rows("SELECT COUNT(*) FROM events")[0][0]
total_alerts = rows("SELECT COUNT(*) FROM alerts")[0][0]
failures = rows("SELECT COUNT(*) FROM events WHERE result='failure'")[0][0]

by_sev = rows("SELECT severity, COUNT(*) FROM alerts GROUP BY severity ORDER BY COUNT(*) DESC")
by_action = rows("SELECT action, COUNT(*) FROM events GROUP BY action ORDER BY COUNT(*) DESC LIMIT 8")
fail_ips = rows("SELECT ip, COUNT(*) FROM events WHERE result='failure' GROUP BY ip ORDER BY COUNT(*) DESC LIMIT 5")
alerts = rows("SELECT id, severity, rule, user, time, mitre FROM alerts ORDER BY time")

alert_rows = "\n".join(
    f"<tr class='{a[1].lower()}'><td>{html.escape(a[0])}</td><td>{html.escape(a[1])}</td>"
    f"<td>{html.escape(a[2])}</td><td>{html.escape(a[3])}</td>"
    f"<td>{html.escape(a[4])}</td><td>{html.escape(a[5])}</td></tr>"
    for a in alerts
)

page = f"""<!doctype html>
<html><head><meta charset="utf-8"><title>Threat Detection Dashboard</title>
<style>
body {{ font-family: Arial, sans-serif; margin: 24px; background: #f4f6f8; color: #222; }}
h1 {{ margin-bottom: 4px; }}
.cards {{ display: flex; gap: 16px; margin: 16px 0; }}
.card {{ background: #fff; padding: 16px 24px; border-radius: 8px; box-shadow: 0 1px 3px #0002; }}
.card b {{ font-size: 28px; display: block; }}
.panel {{ background: #fff; padding: 16px; border-radius: 8px; margin-bottom: 16px; box-shadow: 0 1px 3px #0002; }}
.row {{ display: flex; align-items: center; margin: 6px 0; }}
.lab {{ width: 190px; font-size: 14px; }}
.bar {{ height: 16px; border-radius: 3px; min-width: 2px; max-width: 55%; }}
.val {{ margin-left: 8px; font-size: 14px; }}
table {{ border-collapse: collapse; width: 100%; font-size: 14px; }}
th, td {{ text-align: left; padding: 8px; border-bottom: 1px solid #ddd; }}
tr.critical td:nth-child(2) {{ color: #b00020; font-weight: bold; }}
tr.high td:nth-child(2) {{ color: #d97700; font-weight: bold; }}
</style></head><body>
<h1>Cloud Threat Detection Dashboard</h1>
<div>Synthetic AWS CloudTrail and Azure sign-in logs</div>
<div class="cards">
  <div class="card"><b>{total_events}</b>events</div>
  <div class="card"><b>{failures}</b>failed events</div>
  <div class="card"><b>{total_alerts}</b>alerts</div>
</div>
<div class="panel"><h3>Alerts by severity</h3>{bars(by_sev, "#b00020")}</div>
<div class="panel"><h3>Top event types</h3>{bars(by_action, "#2a6fdb")}</div>
<div class="panel"><h3>Top source IPs by failed events</h3>{bars(fail_ips, "#d97700")}</div>
<div class="panel"><h3>Alerts</h3>
<table><tr><th>ID</th><th>Severity</th><th>Rule</th><th>User</th><th>Time</th><th>MITRE</th></tr>
{alert_rows}</table></div>
</body></html>"""

with open("reports/dashboard.html", "w", encoding="utf-8") as f:
    f.write(page)
print("Saved reports/dashboard.html")