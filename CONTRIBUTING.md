# Contributing to Veridex

Thank you for helping improve Veridex. Bug fixes, reproducible false positives, accessibility improvements, documentation and model evaluation are welcome.

## Before starting

Read the README, architecture, privacy policy and Code of Conduct. Search existing issues before opening a new one. Discuss large architectural changes or model replacements before implementing them. For security vulnerabilities, use SECURITY.md instead of a public issue.

A useful bug report includes the component, browser/Python version, reproduction steps, expected and observed behavior, and sanitized logs. Use synthetic emails and URLs whenever possible. Never attach authentication tokens, private messages, full browser history or URLs containing private query parameters. Do not click a suspicious URL just to reproduce a report.

## Development workflow

Fork the repository and create a focused branch. Follow the README's local setup and check commands. Keep source changes small and related to one issue. Add regression coverage for behavior changes, including negative cases. Keep credentials in server environment variables. Avoid adding generated archives, local setup notes, cache files or model binaries unless the change specifically requires them.

For inference changes, preserve the scikit-learn model compatibility pin, measure resource impact and explain any prediction changes. An allowlist exception must have a documented owner/provenance, exact scope, and tests for lookalikes, suspicious paths and redirects. Do not suppress all HIGH/CRITICAL predictions or turn a failed scan into a safe verdict.

For new datasets or model files, provide the source, license, collection process, train/test split, random seeds, evaluation results and redistribution permission. Keep private data out of training examples and test fixtures. Never replace a binary model with one downloaded from an untrusted source.

## Pull requests and commits

Use clear, focused commits with a short imperative subject, such as `fix: preserve warning on an external redirect`. In the pull request, explain the problem, resulting behavior, related issue, checks run, and privacy/security or deployment impact. Include screenshots for visible UI changes and before/after predictions for model changes. State limitations honestly; a few passing examples do not establish model accuracy.

The CI workflow runs backend tests, real-model URL regressions, extension tests and packaging. It requires no deployment credentials. Maintainers review pull requests before merging. Keep changes local or on your fork until they are ready for review.

## License and conduct

By submitting a contribution, you confirm that you have the right to share it under the project's MIT source-code license. Third-party materials must retain their original licenses and attribution. Follow CODE_OF_CONDUCT.md. Contact hello@satyammohanty.com for private questions or conduct reports.
