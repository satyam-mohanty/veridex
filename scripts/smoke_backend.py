import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'veridex'))
from backend.main import app
from fastapi.testclient import TestClient

client = TestClient(app)
health = client.get('/health').json()
print(json.dumps(health))
assert health['models_loaded'], 'Models failed to load'
for kind, payload in [
    ('url', {'url': 'https://example.com/'}),
    ('email', {'text': 'URGENT verify your password immediately or your account will be suspended.'}),
    ('sms', {'text': 'Congratulations you won a prize! Claim now and send your OTP.'}),
    ('review', {'text': 'The product arrived on time. The packaging was intact and it works as expected.'}),
]:
    response = client.post('/scan/' + kind, json=payload)
    print(kind, response.status_code, json.dumps(response.json()))
    assert response.status_code == 200
    assert 0 <= response.json()['risk_score'] <= 100
