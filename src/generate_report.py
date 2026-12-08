import json
import re
from collections import defaultdict

PLAYBOOKS = {
    "Brute force login": {
        "contain": "Disable the account or force a password reset; block the source IP; revoke active sessions.",
        "recover": "Review everything the account did after the successful login; rotate its credentials and keys.",
        "prevent": "Enforce MFA, account lockout after repeated failures, and conditional access by location.",
    },
    "Privilege escalation": {
        "contain": "Detach the admin policy immediately; disable the user; revoke sessions and access keys.",
        "recover": "Audit all actions taken with the elevated rights; check for new users, roles or keys.",
        "prevent": "Apply least privilege; block policy-attach actions for non-admins; require approval for IAM changes.",
    },
    "Storage bucket made public": {
        "contain": "Turn on Block Public Access for the bucket and remove the AllUsers grant.",
        "recover": "Check access logs for downloads while it was public; assess what data was exposed.",
        "prevent": "Enable account-level Block Public Access and alert on any ACL or policy change.",
    },
    "MFA disabled": {
        "contain": "Re-enable MFA for the affected account; reset its password; revoke sessions.",
        "recover": "Confirm who removed MFA and why; review the account's activity since.",
        "prevent": "Restrict who can deactivate MFA; alert on every MFA change.",
    },
    "Audit logging stopped": {
        "contain": "Restart logging at once; protect the trail from further changes.",
        "recover": "Treat the gap in logs as a blind spot; investigate that window using other sources.",
        "prevent": "Deny StopLogging and DeleteTrail to everyone but a break-glass role; send logs to a separate account.",
    },
    "Impossible travel": {
        "contain": "Confirm with the user; if not them, reset the password and revoke sessions.",
        "recover": "Review what the second sign-in accessed; check for mailbox rules or new devices.",
        "prevent": "Conditional access by country; require MFA on risky sign-ins.",
    },
    "Password spray": {
        "contain": "Block the source IP; check whether any of the targeted accounts later succeeded.",
        "recover": "Reset passwords for any account that was compromised; review their activity.",
        "prevent": "Enforce MFA, ban common passwords, and alert on one IP failing across many accounts.",
    },
}

def playbook_for(rule):
    for key, value in PLAYBOOKS.items():
        if rule.startswith(key):
            return value
    return {"contain": "-", "recover": "-", "prevent": "-"}

with open("results/alerts.json", "r") as f:
    alerts = json.load(f)

# Group alerts that share an IP address (a simple correlation)
by_ip = defaultdict(list)
for a in alerts:
    m = re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", a["evidence"])
    if m:
        by_ip[m.group()].append(a)

lines = []
lines.append("# Cloud Threat Detection and Incident Response Report")
lines.append("")
lines.append("All logs are synthetic. Detection thresholds were tuned to this dataset.")
lines.append("")
lines.append("## Alert summary")
lines.append("")
lines.append("| ID | Rule | Severity | User | MITRE | Time |")
lines.append("|---|---|---|---|---|---|")
for a in alerts:
    lines.append(f"| {a['id']} | {a['rule']} | {a['severity']} | {a['user']} | {a['mitre']} | {a['time']} |")
lines.append("")

lines.append("## Correlated incidents")
lines.append("")
found = False
for ip, group in by_ip.items():
    if len(group) >= 2:
        found = True
        ids = ", ".join(a["id"] for a in group)
        lines.append(f"- **Source IP {ip}** appears in {ids}. "
                     f"Actions in time order: " + " -> ".join(a["rule"] for a in sorted(group, key=lambda x: x["time"]))
                     + ". Treat these as one incident, not separate alerts.")
if not found:
    lines.append("- No alerts shared a source IP.")
lines.append("")

lines.append("## Incident details")
for a in alerts:
    p = playbook_for(a["rule"])
    lines.append("")
    lines.append(f"### {a['id']}: {a['rule']} ({a['severity']})")
    lines.append(f"- **MITRE ATT&CK:** {a['mitre']}")
    lines.append(f"- **Source:** {a['source']}")
    lines.append(f"- **User or target:** {a['user']}")
    lines.append(f"- **Time:** {a['time']}")
    lines.append(f"- **Evidence:** {a['evidence']}")
    lines.append(f"- **Containment:** {p['contain']}")
    lines.append(f"- **Recovery:** {p['recover']}")
    lines.append(f"- **Prevention:** {p['prevent']}")

lines.append("")
lines.append("## Limitations")
lines.append("- Logs are synthetic, so real-world noise and false positives are not tested.")
lines.append("- Rules use fixed thresholds (for example 5 failed logins, or 60 minutes for impossible travel).")
lines.append("- The impossible-travel rule compares countries only, not distance.")
lines.append("- MITRE ATT&CK mappings should be checked against attack.mitre.org.")
lines.append("- This is a Python detection engine, not a full SIEM.")
lines.append("")

with open("reports/incident-response-report.md", "w", encoding="utf-8") as f:
    f.write("\n".join(lines))

print("Saved reports/incident-response-report.md")