# Cloud Threat Detection and Incident Response Lab

A detection pipeline written in Python that reads synthetic AWS CloudTrail and Azure sign-in logs, stores them in SQLite, raises alerts tagged with MITRE ATT&CK techniques, and produces a dashboard and an incident response report.

![Dashboard](screenshots/dashboard.png)

## What it detects
- Brute force login followed by success
- Admin policy attached (privilege escalation)
- Storage bucket made public
- MFA disabled
- Audit logging stopped
- Impossible travel
- Password spray

## Pipeline
1. `src/generate_logs.py` creates fake logs with 7 hidden attacks
2. `src/detect.py` applies 7 rules and writes `results/alerts.json`
3. `src/store.py` loads events and alerts into SQLite (`results/siem.db`)
4. `src/search.py` searches events by user, IP, action or result
5. `src/dashboard.py` builds `reports/dashboard.html`
6. `src/generate_report.py` writes `reports/incident-response-report.md`
7. `tests/test_detect.py` runs 16 unit tests, including false-positive checks

## Run it
```
python src/generate_logs.py
python src/detect.py
python src/store.py
python src/dashboard.py
python src/generate_report.py
python tests/test_detect.py
python src/search.py --ip 198.51.100.20
```

## Results
7 attacks planted, 7 alerts raised, and no alerts on normal activity. Alerts that share a source IP are grouped into one incident (`contractor-user` gained admin, removed MFA and stopped logging from one address).

## Limitations
- The logs are synthetic and the rules were written knowing what is hidden, so catching all 7 is expected. This does not show how they cope with real, noisy logs.
- Thresholds are fixed. The brute-force rule counts failures across the whole log with no time window.
- Impossible travel compares countries only, not distance.
- MITRE mappings should be checked against attack.mitre.org.
- This is a Python pipeline, not a full SIEM. A laptop with 8 GB of RAM was too small for Elastic or Wazuh. The same rules could be rewritten as Elastic or Microsoft Sentinel queries.