# 15D Wings™ Authority Assist API

Supplemental compatibility and recovery Worker for the existing Strategic Authority API. It does not replace the core API or become a second authority source of truth.

## Responsibilities

- Proxies existing `/v1/authority/*` operations to the core Authority Worker, preserving its authentication, response envelopes and request IDs.
- Repairs the settlement queue join: every mission referenced by a returned inbound transaction is fetched by canonical mission UUID regardless of its `payment_verified` state. The unverified mission queue is also retained.
- Provides the front-end's existing `/v1/authority-data/missions/:id`, `/assurance`, and `/audit` read contracts.
- Validates Strategic Authority sessions against the existing session table.

## Critical session compatibility detail

The core Authority API stores `SHA-256(token)` as standard Base64. The previous supplemental Data API implementation calculated hexadecimal SHA-256, which cannot match those existing session rows. This Worker intentionally uses standard Base64 to match the core API byte-for-byte.

## Configuration

Set these Worker secrets (never expose them in browser environment variables):

- `SUPABASE_URL`
- `SUPABASE_SERVICE_ROLE_KEY`

Configure `ALLOWED_ORIGINS` with the exact production front-end origin(s), comma-separated. `AUTHORITY_CORE_URL` currently points to the existing core Worker and can be changed if its deployed URL changes.

## Endpoints

- `GET /health`
- `GET /v1/authority/settlements` — authenticated, repaired settlement/mission join
- `GET /v1/authority-data/missions/:id` — authenticated mission detail, assurance and documents
- `GET /v1/authority-data/missions/:id/assurance`
- `GET /v1/authority-data/missions/:id/audit`
- Other `/v1/authority/*` paths are proxied to the existing core API.

All responses are no-store and include `X-Request-ID`. No database write or mission state transition is performed by this Worker.

## Front-end integration

Set the server/client build variable `NEXT_PUBLIC_AUTHORITY_ASSIST_API_BASE` to the deployed Worker URL. Use it as both the Authority API base and Authority Data API base. Do not set the Supabase service-role key in any `NEXT_PUBLIC_*` variable.

## Deployment

This repository intentionally has no automatic Cloudflare deployment workflow. Install dependencies, run `npm run typecheck`, inspect `wrangler.toml`, set the Worker secrets, and deploy manually through the authorised Cloudflare process.
