# Security policy

Veridex is an evolving research and hobby project. Only the current main branch is maintained; there is no enterprise support or response-time guarantee. Risk predictions are advisory, and the public API has no user authentication. A production operator must assess traffic abuse, data handling and hosting limits before release.

## Reporting a vulnerability

Email **hello@satyammohanty.com** privately with the affected version/commit, component, impact, sanitized reproduction steps and suggested mitigation if available. Do not publish exploit details or credentials in GitHub issues. If a secret was exposed, revoke it through its provider before reporting. Avoid including personal messages or unrelated third-party data.

Please give the maintainer time to investigate and coordinate a fix before public disclosure. Do not scan other users' accounts, send bulk requests, or alter a real global safe list to demonstrate a vulnerability. Use a local test database and synthetic inputs.

## Security boundaries

Personal safe overrides are a user's local preference. Only the operator can approve global hostnames through Turso or an explicit server-side allowlist. Public feedback cannot create approvals. Redirect checks reject nonpublic destinations and restrict outbound ports. These safeguards reduce risk but do not establish that every destination is safe.

Model pickle files are executable artifacts and must come from a trusted source. Keep API/database credentials out of extension code and the Git repository. Render, Turso and GitHub have separate security and access policies. See veridex/public/privacy.html for the data flow.
