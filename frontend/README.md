# OriginTrace Frontend

React + TypeScript web interface for OriginTrace, built with Vite and CSS Modules.

## Requirements

- Node.js 20+

## Install

```bash
cd frontend
npm install
```

## Running with the Backend

Start the backend in terminal 1 from the repository root:

```bash
python scripts/dev_server.py
```

Start the frontend dev server in terminal 2:

```bash
cd frontend
npm run dev
```

Open `http://localhost:5173` (and `http://localhost:5173/design` in development to inspect the component and token preview page; `/design` is not registered in production builds).

## Quality Checks

Run typechecking, linting, unit/accessibility tests, and the production build in order:

```bash
npm run check
```

## Folder Map

- `src/styles/` — Design tokens (`tokens.css`) and base element styles (`base.css`).
- `src/theme/` — `ThemeContext` (`system`, `light`, `dark`).
- `src/api/` — Typed `apiFetch` client, endpoint helpers, and request/response types.
- `src/auth/` — `sessionStorage` wrapper, `AuthContext`, and `RequireAuth`.
- `src/lib/` — SHA-256 browser hashing, formatting, outcome copy, and WCAG contrast helpers.
- `src/components/` — Reusable UI primitives with CSS Modules.
- `src/layout/` — `AppShell`, `Header`, `MobileNav`, and `Footer`.
- `src/pages/` — Route pages (`VerifyPage`, `RegisterPage`, `RecordsPage`, `RecordDetailPage`, `LoginPage`, `SignupPage`, `NotFoundPage`, `DesignPreviewPage`).

## Design Rules

- Restrained palette using the tokens in `src/styles/tokens.css` only (no gradients, no `backdrop-filter`, no neon/glow effects, no emoji).
- Typography uses locally bundled IBM Plex Sans (`400`, `500`, `600`) and IBM Plex Mono (`400`, `500`) only.
- Semantic tones: green (`match`) only for exact matches, neutral slate (`neutral`) for no match, amber (`caution`) for insufficient provenance, red (`danger`) only for errors.
- Visible focus ring (`2px solid var(--focus)`) on all interactive controls and full keyboard operability.

## Security Notes

- The bearer session token is stored in memory and `sessionStorage` only (never `localStorage`, never in URLs).
- Serve the application over HTTPS in any real deployment.
- Recommended production response headers:
  - `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'`
  - `X-Content-Type-Options: nosniff`
  - `Referrer-Policy: no-referrer`
