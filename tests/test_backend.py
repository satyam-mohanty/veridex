import importlib
import os
import sqlite3
import sys
import tempfile
import types
import unittest
from unittest.mock import Mock, patch

from fastapi.testclient import TestClient

predict = types.ModuleType("predict")
for name in ("email", "sms", "url", "review"):
    setattr(predict, "predict_" + name, Mock(return_value={"label": "genuine" if name == "review" else "legitimate", "confidence": .95}))
predict.TRUSTED_DOMAINS = set()
predict._extract_root_domain = lambda url: "example.com"
features = types.ModuleType("url_features")
features.extract_url_features = lambda value: {}
features.compute_url_risk_score = lambda value: 0
explanations = types.ModuleType("explainability")
explanations.explain_email = lambda value: []
explanations.explain_sms = lambda value: []
sys.modules.update({"predict": predict, "url_features": features, "explainability": explanations})
main = importlib.import_module("backend.main")
from backend import feedback_store, redirects


class BackendTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.env = patch.dict(os.environ, {"FEEDBACK_DB_PATH": self.temp.name + "/feedback.sqlite3", "GLOBAL_SAFE_DOMAINS": ""})
        self.env.start()
        self.client = TestClient(main.app)
        self.record = {"id": "test-feedback", "input": "https://example.com/", "input_type": "url", "correct_label": "legitimate"}

    def tearDown(self):
        self.env.stop()
        self.temp.cleanup()

    def test_reports_never_approve_a_domain(self):
        from backend import db
        db._cache.clear()
        with patch.dict(os.environ, {"GLOBAL_SAFE_THRESHOLD": "1"}):
            for count in range(10):
                db.record_safe_feedback(self.record["input"], "url", str(count))
            self.assertFalse(db.is_globally_safe(self.record["input"]))
            db._cache.clear()
            self.assertFalse(db.is_globally_safe(self.record["input"]))

    def test_owner_approval_and_revocation(self):
        from backend import db
        db._cache.clear()
        db.record_safe_feedback(self.record["input"], "url", "report")
        with sqlite3.connect(os.environ["FEEDBACK_DB_PATH"]) as local:
            local.execute("INSERT INTO global_safe_domains (domain) VALUES (?)", ("example.com",))
        self.assertTrue(db.is_globally_safe("https://EXAMPLE.com/another"))
        self.assertFalse(db.is_globally_safe("https://sub.example.com/"))
        with sqlite3.connect(os.environ["FEEDBACK_DB_PATH"]) as local:
            local.execute("DELETE FROM global_safe_domains WHERE domain = ?", ("example.com",))
        with patch.object(db.time, "monotonic", return_value=10**15):
            self.assertFalse(db.is_globally_safe(self.record["input"]))

    def test_feedback_retries_are_idempotent(self):
        from backend import db
        for count in range(3):
            self.assertEqual(db.record_safe_feedback(self.record["input"], "url", "one-report"), 1)

    def test_external_store_commits_and_controls_only_moderated_overrides(self):
        adapter = types.SimpleNamespace(save_feedback=Mock(), is_globally_safe=lambda host: host == "example.com")
        with patch.object(feedback_store, "_adapter", adapter), patch("backend.main.turso_configured", return_value=True), patch("backend.main.record_safe_feedback") as record:
            self.assertEqual(self.client.post("/feedback", json=self.record).json()["status"], "received")
            self.assertTrue(feedback_store.is_globally_safe("https://EXAMPLE.com/any"))
            self.assertFalse(feedback_store.is_globally_safe("https://other.example.com/"))
        record.assert_called_once()

    def test_external_failure_retains_temporary_copy(self):
        adapter = types.SimpleNamespace(save_feedback=Mock(side_effect=OSError("unavailable")))
        with patch.object(feedback_store, "_adapter", adapter), patch("backend.main.turso_configured", return_value=False):
            self.assertEqual(self.client.post("/feedback", json=self.record).status_code, 202)

    def test_unwritable_store_uses_memory(self):
        with patch.object(feedback_store, "connection", side_effect=OSError("read only")):
            self.assertEqual(feedback_store.save_feedback(self.record), "memory")
        self.assertIn("test-feedback", feedback_store._memory)

    def test_privacy_page_is_served(self):
        response = self.client.get("/privacy")
        self.assertEqual(response.status_code, 200)
        self.assertIn("text/html", response.headers["content-type"])
        self.assertIn("hello@satyammohanty.com", response.text)

    def test_text_routes_and_missing_models(self):
        for kind in ("email", "sms", "review"):
            response = self.client.post("/scan/" + kind, json={"text": "A normal message"})
            self.assertEqual(response.status_code, 200)
            self.assertNotIn("matches known", " ".join(response.json()["reasons"]))
        with patch.object(main, "MODELS_LOADED", False):
            self.assertEqual(self.client.get("/health").json()["status"], "unavailable")
            self.assertEqual(self.client.post("/scan/email", json={"text": "hello"}).status_code, 503)

    def test_invalid_input_and_oversized_requests(self):
        self.assertEqual(self.client.post("/feedback", json={**self.record, "input_type": "invalid"}).status_code, 422)
        self.assertEqual(self.client.post("/scan/url", json={"url": "file:///etc/passwd"}).status_code, 422)
        self.assertEqual(self.client.post("/scan/email", json={"text": "x" * 20001}).status_code, 422)

    def test_chain_uses_worst_hop_and_does_not_promote_failed_redirect_checks(self):
        high = main.ScanResponse(input_type="url", label="phishing", confidence=.9, risk_level="HIGH", risk_score=80, reasons=["Suspicious"], scan_timestamp=main.timestamp())
        low = high.model_copy(update={"label": "legitimate", "risk_level": "LOW", "risk_score": 5})
        with patch.object(main, "url_result", side_effect=[high, low]), patch.object(main, "follow_redirects", return_value=["https://bad.example/", "https://example.com/"]):
            result = self.client.post("/scan/url/chain", json={"url": "https://bad.example/"}).json()
            self.assertEqual(result["risk_level"], "HIGH")
        with patch.object(main, "follow_redirects", side_effect=TimeoutError()):
            result = self.client.post("/scan/url/chain", json={"url": "https://example.com/"}).json()
            self.assertFalse(result["final_url_safe"])
            self.assertIn("could not finish", result["reasons"][-1])

    def test_redirects_reject_private_destinations_before_connecting(self):
        for address in ("127.0.0.1", "10.0.0.1", "169.254.169.254", "::1"):
            with patch.object(redirects.socket, "getaddrinfo", return_value=[(None, None, None, None, (address, 443))]), patch.object(redirects.urllib3, "HTTPSConnectionPool") as pool:
                with self.assertRaises(ValueError):
                    redirects.follow_redirects("https://example.com/")
                pool.assert_not_called()

    def test_redirect_connection_is_pinned_and_next_hop_revalidated(self):
        response = types.SimpleNamespace(status=302, headers={"Location": "http://127.0.0.1/"}, close=Mock())
        pool = Mock()
        pool.urlopen.return_value = response
        dns = [[(None, None, None, None, ("8.8.8.8", 443))], [(None, None, None, None, ("127.0.0.1", 80))]]
        with patch.object(redirects.socket, "getaddrinfo", side_effect=dns), patch.object(redirects.urllib3, "HTTPSConnectionPool", return_value=pool) as constructor:
            with self.assertRaises(ValueError):
                redirects.follow_redirects("https://example.com/")
            self.assertEqual(constructor.call_args.kwargs["host"], "8.8.8.8")
            self.assertEqual(constructor.call_args.kwargs["server_hostname"], "example.com")
            self.assertEqual(pool.urlopen.call_args.kwargs["headers"]["Host"], "example.com")


if __name__ == "__main__":
    unittest.main()
