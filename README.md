# Veridex

AI-assisted phishing detection for websites, links, emails, SMS messages and product reviews. Built with a Manifest V3 Chrome extension, FastAPI, scikit-learn and a React dashboard.

[Overview](#features) · [Get started](#get-started) · [Architecture](docs/ARCHITECTURE.md) · [Contributing](CONTRIBUTING.md) · [Privacy](veridex/public/privacy.html) · [Security](SECURITY.md) · [License](LICENSE)

## Features

- Automatic current-page and outbound-link checks with risk badges.
- Gmail/Outlook message annotations, WhatsApp link checks and review annotations on supported pages.
- Manual URL, email, SMS and review scans, model confidence and expandable reasons.
- Immediate personal safe-site overrides, Undo and recent local scan history.
- Persistent feedback in Turso. Global approvals require an owner-reviewed database entry; user votes never approve sites automatically.
- Redirect checks that validate and pin public IP destinations, with timeouts and incomplete-check reporting.

Risk scores and labels are estimates. False positives and false negatives are possible. Do not use Veridex as the sole basis for trusting a website, entering a password or making a payment. Model confidence is not a calibrated probability of safety.

## Get started

Use Python 3.11 or newer and Node.js 22 for extension checks. Run these from the repository root:

```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r veridex/backend/requirements.txt httpx
python -m uvicorn backend.main:app --app-dir veridex --host 127.0.0.1 --port 8000
```

Open `http://127.0.0.1:8000/docs` for the API. The pinned scikit-learn version must match the saved models. Only load model pickle files from trusted sources: pickle can execute code.

For the extension, `veridex-extension/config.js` defines the API origin. The configured HTTPS deployment sends scan content to the maintainer's API. Read the [privacy policy](veridex/public/privacy.html) before enabling automatic scans. To use your own backend, set its public HTTPS origin there, then run:

```sh
sh veridex-extension/package.sh
```

Load `veridex-extension/` using Chrome → `chrome://extensions` → Developer mode → Load unpacked. The generated `veridex-extension.zip` is a packaging artifact; Chrome's Load unpacked selects a folder. The production packager requires HTTPS. Local backend API exploration works through `/docs` without packaging an extension.

The optional React dashboard is in `veridex/frontend/`; use `npm ci` and `npm run dev` in that directory. Configure `VITE_API_URL` for your backend. Training dependencies such as pandas are not included in the inference requirements.

## Backend configuration

| Variable | Purpose |
| --- | --- |
| `TURSO_DATABASE_URL` | Database connection URL; `libsql://` is converted to HTTPS transport |
| `TURSO_AUTH_TOKEN` | Server-side database secret; never ship it in the extension |
| `GLOBAL_SAFE_DOMAINS` | Optional owner-configured exact hostnames; these are explicit approvals |
| `CORS_ORIGINS` | Comma-separated allowed dashboard origins |
| `FEEDBACK_DB_PATH` | Temporary local fallback SQLite path; defaults under `/tmp` |
| `OMP_NUM_THREADS`, `OPENBLAS_NUM_THREADS` | Set to `1` on small instances |
| `MPLCONFIGDIR` | Writable explanation-tool cache directory, such as `/tmp/veridex-matplotlib` |

`GLOBAL_SAFE_THRESHOLD` is obsolete and has no effect. Local fallback feedback is temporary on ephemeral hosts, and the extension keeps reports queued until durable storage confirms receipt. See [architecture and owner review](docs/ARCHITECTURE.md).

For Render, `veridex/render.yaml` declares the free Python service, repository root directory, health path and secret inputs. Free hosting may sleep, restart or hit usage limits. This repository makes no uptime guarantee.

## Checks

```sh
PYTHONPATH=veridex python -m unittest discover -s tests -p test_backend.py
PYTHONPATH=veridex python -m unittest discover -s tests -p test_url_regression.py
node --test tests/extension.test.mjs
python scripts/smoke_backend.py
```

The backend tests use controlled mocks. URL regressions and the smoke script load the real saved models. Network-dependent redirect behavior is mocked in CI. CI checks changes on pull requests and main-branch pushes; it does not deploy. The model files are present in Git, not Git LFS in this repository.

## Project status and participation

Contributions are welcome through issues and pull requests. Start with [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately following [SECURITY.md](SECURITY.md), and follow the [Code of Conduct](CODE_OF_CONDUCT.md).

The source code is available under the [MIT License](LICENSE). See [third-party and model provenance](THIRD_PARTY_NOTICES.md) for the limits of that license and the current documentation gaps. Open source does not mean every bundled dataset has been independently cleared for redistribution or model training.

Maintained by [Satyam Mohanty](https://github.com/satyam-mohanty). Privacy and security contact: [hello@satyammohanty.com](mailto:hello@satyammohanty.com).
