import sys
import unittest
from datetime import datetime, timedelta

sys.path.insert(0, "src")
import detect

BASE = datetime(2026, 12, 1, 8, 0, 0)

def ts(minute):
    return (BASE + timedelta(minutes=minute)).strftime("%Y-%m-%dT%H:%M:%SZ")

def aws_event(name, minute=0, user="alice", ip="203.0.113.10", error=None, params=None):
    return {"eventTime": ts(minute), "eventName": name, "userName": user,
            "sourceIPAddress": ip, "errorMessage": error,
            "requestParameters": params or {}}

def az_event(minute, user, country="PK", ip="203.0.113.50", result="success"):
    return {"time": ts(minute), "userPrincipalName": f"{user}@acme.example",
            "ipAddress": ip, "country": country, "result": result}

def run_aws(events):
    detect.alerts.clear()
    detect.aws_rules(events)
    return list(detect.alerts)

def run_azure(events):
    detect.alerts.clear()
    detect.azure_rules(events)
    return list(detect.alerts)

class TestAwsRules(unittest.TestCase):
    def test_normal_activity_raises_nothing(self):
        events = [aws_event("ListBuckets"), aws_event("GetObject", 5),
                  aws_event("ConsoleLogin", 10)]
        self.assertEqual(run_aws(events), [])

    def test_single_failed_login_is_not_brute_force(self):
        self.assertEqual(run_aws([aws_event("ConsoleLogin", error="Failed authentication")]), [])

    def test_four_failures_is_below_threshold(self):
        events = [aws_event("ConsoleLogin", i, error="Failed authentication") for i in range(4)]
        self.assertEqual(run_aws(events), [])

    def test_five_failures_is_high(self):
        events = [aws_event("ConsoleLogin", i, error="Failed authentication") for i in range(5)]
        alerts = run_aws(events)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "High")

    def test_failures_then_success_is_critical(self):
        events = [aws_event("ConsoleLogin", i, error="Failed authentication") for i in range(5)]
        events.append(aws_event("ConsoleLogin", 10))
        self.assertEqual(run_aws(events)[0]["severity"], "Critical")

    def test_admin_policy_attach_alerts(self):
        e = aws_event("AttachUserPolicy", params={"userName": "x",
                      "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"})
        self.assertEqual(len(run_aws([e])), 1)

    def test_readonly_policy_attach_is_fine(self):
        e = aws_event("AttachUserPolicy", params={"userName": "x",
                      "policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"})
        self.assertEqual(run_aws([e]), [])

    def test_public_bucket_alerts(self):
        e = aws_event("PutBucketAcl", params={"bucketName": "b", "grantee": "AllUsers"})
        self.assertEqual(len(run_aws([e])), 1)

    def test_private_bucket_acl_is_fine(self):
        e = aws_event("PutBucketAcl", params={"bucketName": "b", "grantee": "alice"})
        self.assertEqual(run_aws([e]), [])

    def test_mfa_deactivation_alerts(self):
        self.assertEqual(len(run_aws([aws_event("DeactivateMFADevice")])), 1)

    def test_stop_logging_alerts(self):
        self.assertEqual(len(run_aws([aws_event("StopLogging", params={"name": "t"})])), 1)

class TestAzureRules(unittest.TestCase):
    def test_same_country_is_fine(self):
        events = [az_event(0, "dave"), az_event(10, "dave")]
        self.assertEqual(run_azure(events), [])

    def test_country_change_after_two_hours_is_fine(self):
        events = [az_event(0, "dave", "PK"), az_event(120, "dave", "GB")]
        self.assertEqual(run_azure(events), [])

    def test_country_change_in_ten_minutes_alerts(self):
        events = [az_event(0, "dave", "PK"), az_event(10, "dave", "RU")]
        self.assertEqual(len(run_azure(events)), 1)

    def test_three_users_failing_is_not_a_spray(self):
        events = [az_event(i, u, "NL", "192.0.2.50", "failure")
                  for i, u in enumerate(["a", "b", "c"])]
        self.assertEqual(run_azure(events), [])

    def test_four_users_failing_is_a_spray(self):
        events = [az_event(i, u, "NL", "192.0.2.50", "failure")
                  for i, u in enumerate(["a", "b", "c", "d"])]
        self.assertEqual(len(run_azure(events)), 1)

if __name__ == "__main__":
    unittest.main(verbosity=2)