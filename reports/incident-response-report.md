# Cloud Threat Detection and Incident Response Report

All logs are synthetic. Detection thresholds were tuned to this dataset.

## Alert summary

| ID | Rule | Severity | User | MITRE | Time |
|---|---|---|---|---|---|
| ALERT-01 | Brute force login | Critical | admin-user | T1110 | 2026-12-01T10:00:00Z |
| ALERT-02 | Privilege escalation: admin policy attached | Critical | contractor-user | T1098 | 2026-12-01T11:20:00Z |
| ALERT-03 | Storage bucket made public | Critical | bob | T1530 | 2026-12-01T12:10:00Z |
| ALERT-04 | MFA disabled | High | contractor-user | T1556.006 | 2026-12-01T13:00:00Z |
| ALERT-05 | Audit logging stopped | Critical | contractor-user | T1562.008 | 2026-12-01T13:10:00Z |
| ALERT-06 | Impossible travel | High | dave@acme.example | T1078 | 2026-12-01T13:10:00Z |
| ALERT-07 | Password spray | High | 6 accounts | T1110.003 | 2026-12-01T14:40:00Z |

## Correlated incidents

- **Source IP 198.51.100.20** appears in ALERT-02, ALERT-04. Actions in time order: Privilege escalation: admin policy attached -> MFA disabled. Treat these as one incident, not separate alerts.

## Incident details

### ALERT-01: Brute force login (Critical)
- **MITRE ATT&CK:** T1110
- **Source:** CloudTrail
- **User or target:** admin-user
- **Time:** 2026-12-01T10:00:00Z
- **Evidence:** 8 failed logins from 198.51.100.7; a successful login followed
- **Containment:** Disable the account or force a password reset; block the source IP; revoke active sessions.
- **Recovery:** Review everything the account did after the successful login; rotate its credentials and keys.
- **Prevention:** Enforce MFA, account lockout after repeated failures, and conditional access by location.

### ALERT-02: Privilege escalation: admin policy attached (Critical)
- **MITRE ATT&CK:** T1098
- **Source:** CloudTrail
- **User or target:** contractor-user
- **Time:** 2026-12-01T11:20:00Z
- **Evidence:** contractor-user attached AdministratorAccess to contractor-user from 198.51.100.20
- **Containment:** Detach the admin policy immediately; disable the user; revoke sessions and access keys.
- **Recovery:** Audit all actions taken with the elevated rights; check for new users, roles or keys.
- **Prevention:** Apply least privilege; block policy-attach actions for non-admins; require approval for IAM changes.

### ALERT-03: Storage bucket made public (Critical)
- **MITRE ATT&CK:** T1530
- **Source:** CloudTrail
- **User or target:** bob
- **Time:** 2026-12-01T12:10:00Z
- **Evidence:** Bucket lab-data-bucket granted to AllUsers
- **Containment:** Turn on Block Public Access for the bucket and remove the AllUsers grant.
- **Recovery:** Check access logs for downloads while it was public; assess what data was exposed.
- **Prevention:** Enable account-level Block Public Access and alert on any ACL or policy change.

### ALERT-04: MFA disabled (High)
- **MITRE ATT&CK:** T1556.006
- **Source:** CloudTrail
- **User or target:** contractor-user
- **Time:** 2026-12-01T13:00:00Z
- **Evidence:** MFA removed for admin-user by contractor-user from 198.51.100.20
- **Containment:** Re-enable MFA for the affected account; reset its password; revoke sessions.
- **Recovery:** Confirm who removed MFA and why; review the account's activity since.
- **Prevention:** Restrict who can deactivate MFA; alert on every MFA change.

### ALERT-05: Audit logging stopped (Critical)
- **MITRE ATT&CK:** T1562.008
- **Source:** CloudTrail
- **User or target:** contractor-user
- **Time:** 2026-12-01T13:10:00Z
- **Evidence:** StopLogging on trail main-trail by contractor-user
- **Containment:** Restart logging at once; protect the trail from further changes.
- **Recovery:** Treat the gap in logs as a blind spot; investigate that window using other sources.
- **Prevention:** Deny StopLogging and DeleteTrail to everyone but a break-glass role; send logs to a separate account.

### ALERT-06: Impossible travel (High)
- **MITRE ATT&CK:** T1078
- **Source:** Azure sign-in
- **User or target:** dave@acme.example
- **Time:** 2026-12-01T13:10:00Z
- **Evidence:** Signed in from PK then RU 10 minutes apart
- **Containment:** Confirm with the user; if not them, reset the password and revoke sessions.
- **Recovery:** Review what the second sign-in accessed; check for mailbox rules or new devices.
- **Prevention:** Conditional access by country; require MFA on risky sign-ins.

### ALERT-07: Password spray (High)
- **MITRE ATT&CK:** T1110.003
- **Source:** Azure sign-in
- **User or target:** 6 accounts
- **Time:** 2026-12-01T14:40:00Z
- **Evidence:** 6 different accounts failed login from 192.0.2.50
- **Containment:** Block the source IP; check whether any of the targeted accounts later succeeded.
- **Recovery:** Reset passwords for any account that was compromised; review their activity.
- **Prevention:** Enforce MFA, ban common passwords, and alert on one IP failing across many accounts.

## Limitations
- Logs are synthetic, so real-world noise and false positives are not tested.
- Rules use fixed thresholds (for example 5 failed logins, or 60 minutes for impossible travel).
- The impossible-travel rule compares countries only, not distance.
- MITRE ATT&CK mappings should be checked against attack.mitre.org.
- This is a Python detection engine, not a full SIEM.
