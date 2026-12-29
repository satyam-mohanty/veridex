# Veridex backend

FastAPI inference and persistent feedback for the Veridex extension and dashboard. The canonical project documentation, installation commands, configuration and tests are in the [root README](../README.md).

The API provides `/health`, `/privacy`, `/scan/url`, `/scan/url/chain`, `/scan/email`, `/scan/sms`, `/scan/review`, `/feedback` and `/docs`. The Render entry is render.yaml. Database credentials belong in server environment variables.

See the [architecture](../docs/ARCHITECTURE.md), [contribution guide](../CONTRIBUTING.md), [security policy](../SECURITY.md), [privacy policy](public/privacy.html) and [model provenance notice](../THIRD_PARTY_NOTICES.md).
