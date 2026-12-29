# Architecture and operation

The extension service worker sends URL scans to FastAPI and stores current-tab results in Chrome session storage. Content scripts annotate supported messages, links and reviews. The popup offers manual scans and local history. The optional React dashboard calls the same API.

## API and models

`GET /health` returns application/model readiness and a Turso SELECT 1 connectivity result. It does not establish classifier accuracy or confirm that every model has been loaded. The review model loads on first use. `POST /scan/url`, `/scan/url/chain`, `/scan/email`, `/scan/sms`, and `/scan/review` analyze inputs; `/feedback` accepts corrections. `/docs` contains the request schemas.

URL predictions combine a TF-IDF character-ngram random forest with heuristic signals and existing curated-domain policies. Both original and redirected URLs are analyzed; the chain returns the highest risk. Redirect failures are reported as incomplete checks. Broad pre-existing trusted-root rules remain, so shared-hosting policy and open redirects still require scrutiny.

A reproduced false positive gave https://www.iana.org/help/example-domains a 96% phishing prediction with zero heuristic risk. Exact official HTTPS IANA hosts now receive a curated exception only when heuristic risk is zero. No model confidence is invented. The exception is deliberately narrow and does not establish that the learned classifier's broader false-positive problem has been solved. A representative labeled benchmark and documented retraining remain future work.

## Personal overrides and owner approvals

`user_safe_list` in chrome.storage.local stores exact normalized hostnames. Marking safe immediately updates the current tabs and badge; Undo removes the preference and rescans. The extension separately queues a report for the backend. Undo cannot retract a report that has already been delivered. History is historical and can retain a prior Marked safe entry after Undo.

Turso stores reports in `url_feedback`, retry IDs in `feedback_receipts`, and owner approvals in `global_safe_domains`. Reports and their counts never create global approvals. Only the database operator writes approvals using the Turso dashboard/CLI; there is no public approval route. The server caches approval lookups for 60 seconds, including negative results. Failed lookups do not grant approval. Changing GLOBAL_SAFE_THRESHOLD has no effect; remove it from deployment settings.

To review candidates, use Turso's SQL editor:

```sql
SELECT domain, safe_votes, updated_at
FROM url_feedback
WHERE input_type = 'url'
ORDER BY updated_at DESC;
```

After investigating a hostname, the operator can approve or revoke it. These examples use a documentation hostname; replace it with the exact hostname you reviewed:

```sql
INSERT OR IGNORE INTO global_safe_domains (domain) VALUES ('example.com');
DELETE FROM global_safe_domains WHERE domain = 'example.com';
```

The optional GLOBAL_SAFE_DOMAINS environment variable is also an operator-controlled exact-host list. It is not populated by public reports. Changing it requires a service restart/deployment.

## Privacy and hosting

Scan URLs and text go to the configured API. Redirect inspection sends HEAD requests to public destinations. Reports persist in Turso; local fallback is temporary and produces queued_local rather than claiming durable delivery. See privacy.html for retention and contact information.

Render's free instance has tight RAM and uptime limits. The app uses one worker, reuses email/SMS models for explanations and lazy-loads the review model. Local measurements are not a guarantee of Linux container memory or concurrent-load performance. Limit abuse and monitor actual resource use before broad release.
