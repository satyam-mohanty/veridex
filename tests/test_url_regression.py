import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
from backend.main import app
from predict import predict_url


class URLRegressionTests(unittest.TestCase):
    def test_official_iana_reference_hosts(self):
        for url in ["https://iana.org/", "https://www.iana.org/", "https://www.iana.org/help/example-domains"]:
            with self.subTest(url=url):
                result = predict_url(url)
                self.assertEqual(result["label"], "legitimate")
                self.assertEqual(result["confidence"], 0)
                self.assertIn("curated exception", result["suspicious_features"][0])
                response = TestClient(app).post("/scan/url", json={"url": url})
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.json()["risk_level"], "LOW")

    def test_lookalikes_do_not_receive_reference_exception(self):
        for url in ["https://iana.org.evil.example/help/example-domains", "https://evil.iana.org/", "https://notiana.org/", "http://www.iana.org/", "https://www.iana.org/verify/password/account"]:
            with self.subTest(url=url):
                reasons = predict_url(url)["suspicious_features"]
                self.assertFalse(any("curated exception" in reason for reason in reasons))

    def test_suspicious_paths_still_warn(self):
        client = TestClient(app)
        for url in ["https://www.iana.org/verify/password/account", "https://login-secure-paypa1.xyz/verify/account"]:
            result = client.post("/scan/url", json={"url": url}).json()
            self.assertIn(result["risk_level"], {"HIGH", "CRITICAL"})

    def test_redirect_to_suspicious_destination_still_warns(self):
        with patch("backend.main.follow_redirects", return_value=["https://www.iana.org/", "https://login-secure-paypa1.xyz/verify/account"]):
            result = TestClient(app).post("/scan/url/chain", json={"url": "https://www.iana.org/"}).json()
        self.assertEqual(result["risk_level"], "CRITICAL")
        self.assertFalse(result["final_url_safe"])


if __name__ == "__main__":
    unittest.main()
