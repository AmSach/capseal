import importlib.util
import pathlib
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("capseal", ROOT / "capseal.py")
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(MODULE)


class CapsealTests(unittest.TestCase):
    def setUp(self) -> None:
        self.secret = b"correct horse battery staple"

    def test_issue_and_verify(self) -> None:
        issued = MODULE.issue_token(self.secret, "sensor-7", ["telemetry:write"], now=100)
        self.assertTrue(issued["success"])
        verified = MODULE.verify_token(issued["result"], self.secret, "telemetry:write", now=101)
        self.assertTrue(verified["success"])
        self.assertEqual(verified["result"]["sub"], "sensor-7")

    def test_tampering_and_wrong_secret_fail(self) -> None:
        issued = MODULE.issue_token(self.secret, "sensor-7", ["read"], now=100)
        token = issued["result"]
        altered = token[:-1] + ("A" if token[-1] != "A" else "B")
        self.assertFalse(MODULE.verify_token(altered, self.secret, now=101)["success"])
        self.assertFalse(MODULE.verify_token(token, b"wrong secret of enough length", now=101)["success"])

    def test_expiry_and_audience(self) -> None:
        issued = MODULE.issue_token(self.secret, "sensor-7", ["read"], ttl_seconds=5, audience="gateway", now=100)
        self.assertFalse(MODULE.verify_token(issued["result"], self.secret, audience="gateway", now=105)["success"])
        self.assertFalse(MODULE.verify_token(issued["result"], self.secret, audience="other", now=101)["success"])

    def test_replay_budget(self) -> None:
        issued = MODULE.issue_token(self.secret, "sensor-7", ["read"], max_uses=2, now=100)
        guard = MODULE.ReplayGuard()
        self.assertTrue(MODULE.verify_token(issued["result"], self.secret, now=101, replay_guard=guard)["success"])
        self.assertTrue(MODULE.verify_token(issued["result"], self.secret, now=102, replay_guard=guard)["success"])
        self.assertFalse(MODULE.verify_token(issued["result"], self.secret, now=103, replay_guard=guard)["success"])

    def test_validation_rejects_bad_inputs(self) -> None:
        self.assertFalse(MODULE.issue_token(b"short", "sensor", ["read"])["success"])
        self.assertFalse(MODULE.issue_token(self.secret, "", ["read"])["success"])
        self.assertFalse(MODULE.issue_token(self.secret, "sensor", ["read"], ttl_seconds=0)["success"])
        self.assertFalse(MODULE.issue_token(self.secret, "sensor", ["read", "read"])["success"])


if __name__ == "__main__":
    unittest.main()
