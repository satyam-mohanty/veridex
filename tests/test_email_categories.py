import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'veridex'))
from backend.email_analysis import analyze_email, known_domain


class EmailCategoryTests(unittest.TestCase):
    def test_food_offer(self):
        result = analyze_email('Get 40% off dinner. Use coupon DINNER. Order online. Unsubscribe.', 'offers@zomato.com')
        self.assertEqual(result['category'], 'promotional')
        self.assertEqual(result['risk_level'], 'LOW')
        self.assertTrue(result['sender_recognized'])
        self.assertFalse(result['sender_authenticated'])

    def test_order(self):
        result = analyze_email('Your order is confirmed. Thank you for your payment. Track your order in the app.', 'orders@swiggy.in')
        self.assertEqual(result['category'], 'transactional')
        self.assertEqual(result['risk_level'], 'LOW')

    def test_banking(self):
        result = analyze_email('Your account statement is ready. Never share your password or OTP with anyone.', 'alerts@hdfc.bank.in')
        self.assertEqual(result['category'], 'banking')
        self.assertEqual(result['risk_level'], 'LOW')

    def test_banking_authentication_notice_is_not_a_secret_request(self):
        result = analyze_email('Your one-time code for signing in is 123456. Do not share it with anyone.', 'alerts@sbi.bank.in')
        self.assertEqual(result['category'], 'banking')
        self.assertEqual(result['risk_level'], 'LOW')

    def test_secret_request_overrides_promotion_and_brand(self):
        result = analyze_email('Special offer! Please send your OTP and password to receive this discount.', 'offers@zomato.com')
        self.assertEqual(result['risk_level'], 'HIGH')

    def test_account_threat_with_unrecognized_login_link(self):
        result = analyze_email('Your account will be suspended. Verify your identity at the link to sign in.', links=['https://unrecognized.example/login'])
        self.assertEqual(result['risk_level'], 'HIGH')

    def test_lookalike_domain_not_trusted(self):
        self.assertEqual(known_domain('zomato.com.attacker.net'), '')
        self.assertEqual(known_domain('fake-swiggy.com'), '')
        result = analyze_email('Your order receipt is available.', 'orders@swiggy.com', links=['https://swiggy.com.attacker.net/receipt'])
        self.assertEqual(result['risk_level'], 'HIGH')

    def test_category_does_not_authenticate_sender(self):
        result = analyze_email('Your bank statement is ready.', 'Fake Bank <attacker@unknown.example>')
        self.assertEqual(result['category'], 'banking')
        self.assertFalse(result['sender_recognized'])
        self.assertFalse(result['sender_authenticated'])


if __name__ == '__main__':
    unittest.main()

class BrandDomainTests(unittest.TestCase):
    def test_verified_domains_and_lookalike_boundaries(self):
        from predict import predict_url, _extract_root_domain
        for host in ('zomato.com', 'swiggy.com', 'swiggy.in', 'hdfc.bank.in', 'icici.bank.in', 'sbi.bank.in'):
            self.assertEqual(predict_url('https://' + host + '/')['label'], 'legitimate')
        self.assertNotEqual(_extract_root_domain('https://hdfc.bank.in.attacker.net/'), 'hdfc.bank.in')
