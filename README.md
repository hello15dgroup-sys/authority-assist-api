# 15D Wings™ Authority Assist API

Supplemental compatibility and recovery Worker for the existing Strategic Authority API. It does not replace the core API or become a second authority source of truth.

## Responsibilities

- Proxies supported non-authentication `/v1/authority/*` operations to the core Authority Worker, preserving its response envelopes and request IDs. Login and logout are explicitly rejected here and must go directly to the canonical Authority API.
- Repairs the settlement queue join: every mission referenced by a returned inbound transaction is fetched by its canonical text mission ID regardless of its `payment_verified` state. The unverified mission queue is also retained.
- Provides the front-end's existing `/v1/authority-data/missions/:id`, `/assurance`, and `/audit` read contracts; mission-scoped core endpoints are also intercepted where the original API's UUID assumptions conflict with the database's text mission IDs.
- Validates Strategic Authority sessions against the existing session table.
- Exposes a founder-only Operations Lead appointment route that verifies the active `icc_authority_principals` binding, signs a replay-protected HMAC request, and forwards provisioning to the dedicated ICC Worker. The ICC Worker remains the only staff identity/invitation provisioning engine and sends the invitation through the existing GAS mail engine.

## Critical session compatibility detail

The live `strategic_authority_sessions.token_hash` values are 64-character hexadecimal SHA-256 digests. The existing Strategic Authority supplemental data Worker uses the same representation. This Worker uses lowercase hexadecimal SHA-256 so existing sessions validate consistently. The live schema stores `missions.id` as TEXT and `missions.mission_uuid` as UUID; mission references are canonical, and the existing `resolve_mission_id(text)` RPC resolves either supported identifier to the canonical text ID.

## ICC Operations Lead provisioning

`POST /v1/icc/staff/operations-leads` is restricted to the active Strategic Authority principal. Assist validates the Core bearer session, confirms the active `icc_authority_principals` record, then forwards a signed HMAC-SHA256 request over the private Cloudflare service binding `ICC_PROVISIONING_SERVICE` to the ICC Worker endpoint `/internal/authority/operations-lead`. The ICC Worker owns Supabase Auth identity creation, ICC staff invitation creation, one-time access code generation, and invitation delivery through the existing GAS mail engine. Operations Leads do not receive staff appointment permissions.

Configure the private service binding to `icc-admin-15dwings` in `wrangler.toml`, and set the same `STRATEGIC_AUTHORITY_SHARED_SECRET` as a secret on both Assist and ICC Workers. Do not put this secret in source control or browser code.

Request body for the appointment route:
```json
{
  "email": "operations.lead@example.com",
  "display_name": "ICC Operations Lead",
  "base_icao": "DNMM",
  "preferred_language": "en",
  "jurisdiction_icao": "DNMM"
}
```

The jurisdiction is optional at the Assist boundary; when supplied, the ICC Worker must resolve it to exactly one active ICC jurisdiction. The ICC Worker creates the Supabase Auth user and ICC invitation through its existing provisioning function, then sends the one-time access code using the configured GAS mail engine. The response returns the ICC staff identity and one-time code only to the authenticated Strategic Authority caller; treat it as a secret and never log or persist it in the browser.

## Configuration

The private `ICC_PROVISIONING_SERVICE` service binding is declared in `wrangler.toml` and targets the `icc-admin-15dwings` Worker. No public ICC Worker URL is required.

Set these Worker secrets (never expose them in browser environment variables):

- `SUPABASE_URL`
- `SUPABASE_SERVICE_ROLE_KEY`
- `STRATEGIC_AUTHORITY_SHARED_SECRET` — same high-entropy secret configured on the ICC Worker for HMAC provisioning.

Configure these Worker variables:

- `ALLOWED_ORIGINS` — exact production front-end origin(s), comma-separated.
- `AUTHORITY_CORE_URL` — canonical Core Worker origin.

## Endpoints

- `GET /health`
- `POST /v1/icc/staff/operations-leads` — founder-only Operations Lead appointment; requires a valid Core session and active Strategic Authority principal, then signs and forwards the request to the ICC Worker.
- `GET /v1/authority/settlements` — authenticated, repaired settlement/mission join (linked missions are returned even when already payment-verified)
- `GET /v1/authority/missions/:id/payments` — authenticated text-ID compatible payment history
- `POST /v1/authority/missions/:id/assurance` — authenticated assurance evidence recording and audit
- `POST /v1/authority/missions/:id/payments/manual-settlement` — authenticated text-ID compatible manual settlement
- `POST /v1/authority/settlements/verify` — authenticated text-ID compatible settlement verification
- `GET /v1/authority/missions/:id/readiness` — returns an explicit NOT_COMPUTED result because the connected database currently has no authoritative readiness RPC; it never invents readiness.
- `GET /v1/authority-data/missions/:id` — authenticated mission detail, assurance and documents
- `GET /v1/authority-data/missions/:id/assurance`
- `GET /v1/authority-data/missions/:id/audit`
- Other `/v1/authority/*` paths are proxied to the existing core API.

All responses are no-store and include `X-Request-ID`. Recording assurance writes an evidence row and a corresponding Strategic Authority audit row. Manual settlement and settlement verification call the existing authoritative database RPCs. The Worker does not independently authorize mission activation; readiness remains `NOT_COMPUTED` until an authoritative readiness engine is installed.

## Front-end integration

Keep `NEXT_PUBLIC_AUTHORITY_API_BASE` pointed at the existing canonical Authority Worker. The Authority app must use that core API directly for health, login, logout, and core identity/session lifecycle. Set `NEXT_PUBLIC_AUTHORITY_ASSIST_API_BASE` to this Worker only for the explicit supplemental compatibility/recovery routes. A dedicated `NEXT_PUBLIC_AUTHORITY_DATA_API_BASE` may be configured for mission-data reads; otherwise the app can use Assist's mission-data routes. Assist validates an already-issued core Authority bearer token against the existing Strategic Authority session records; it does not issue or own sessions.

Do not set the Supabase service-role key in any `NEXT_PUBLIC_*` variable.

## Deployment

This repository intentionally has no automatic Cloudflare deployment workflow. Install dependencies, run `npm run typecheck`, inspect `wrangler.toml`, set the Worker secrets, and deploy manually through the authorised Cloudflare process.
