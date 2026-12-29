# Veridex dashboard

Optional React/Vite interface for the Veridex FastAPI backend. From this directory:

```sh
npm ci
npm run dev
```

Configure VITE_API_URL with the backend origin before building. The tracked .env.production is an existing deployment setting and may require updating for your own server. The development fallback in App.jsx is http://127.0.0.1:8000.

Use `npm run build` for a production bundle and `npm run preview` to preview it locally. Database tokens must never appear in Vite environment variables: values prefixed with VITE_ are embedded in browser code.

For project-wide setup, privacy, licensing, security and contribution guidelines, see the [root README](../../README.md).
