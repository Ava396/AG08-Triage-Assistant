import unittest
from triage.workflow import run

def alert(msg, **k):
    return {"id": "T", "authorised": True, "simulated": True, "message": msg, **k}

class TriageTest(unittest.TestCase):
    def test_phishing_is_p1_and_otp_hidden(self):
        r = run(alert("KYC blocked click link OTP 123456", money_lost=10), [])
        self.assertEqual(r["priority"], "P1")
        self.assertNotIn("123456", r["report"])
    def test_unauthorised_rejected(self):
        self.assertEqual(run(alert("x", authorised=False), [])["status"], "REJECTED")
    def test_bad_input_fails_safely(self):
        self.assertEqual(run(alert(""), [])["status"], "FAILED")
    def test_unknown_goes_to_human(self):
        self.assertEqual(run(alert("hello"), [])["category"], "Needs human review")

if __name__ == "__main__":
    unittest.main()
