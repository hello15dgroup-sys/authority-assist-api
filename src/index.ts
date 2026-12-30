export interface Env {
  SUPABASE_URL: string;
  SUPABASE_SERVICE_ROLE_KEY: string;
  AUTHORITY_CORE_URL: string;
  ALLOWED_ORIGINS?: string;
  API_VERSION?: string;
}

type SessionRow = { session_id: string; actor_id: string; expires_at: string };
type AdminRow = { id: string; email: string; full_name: string | null; role: string };
type MissionRow = Record<string, unknown> & { id: string };
type TransactionRow = { id: string; mission_id: string | null; bank_evidence_id: string | null };

const VERSION = "1.0.0";
const MAX_QUEUE_SIZE = 100;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const encoder = new TextEncoder();

function requestHeaders(request: Request, env: Env, requestId: string): Headers {
  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store, max-age=0",
    "Pragma": "no-cache",
    "X-Request-ID": requestId,
    "X-Authority-API-Version": env.API_VERSION || VERSION,
    "X-Authority-Assist-Version": VERSION,
    "Vary": "Origin",
  });
  const origin = request.headers.get("Origin");
  const allowed = (env.ALLOWED_ORIGINS || "").split(",").map((x) => x.trim()).filter(Boolean);
  if (origin && allowed.includes(origin)) {
    headers.set("Access-Control-Allow-Origin", origin);
    headers.set("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    headers.set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Request-ID");
    headers.set("Access-Control-Max-Age", "86400");
  }
  return headers;
}

function json(request: Request, env: Env, requestId: string, status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), { status, headers: requestHeaders(request, env, requestId) });
}

function ok(request: Request, env: Env, requestId: string, data: unknown): Response {
  return json(request, env, requestId, 200, { success: true, version: env.API_VERSION || VERSION, data, request_id: requestId });
}

function fail(request: Request, env: Env, requestId: string, status: number, code: string, message: string): Response {
  return json(request, env, requestId, status, { success: false, version: env.API_VERSION || VERSION, error: { code, message }, request_id: requestId });
}

function bearer(request: Request): string {
  const match = (request.headers.get("Authorization") || "").match(/^Bearer\s+(.+)$/i);
  return match?.[1]?.trim() || "";
}

// Strategic Authority session rows store SHA-256 token hashes as lowercase
// hexadecimal (64 characters). Keep this byte-for-byte compatible with the
// existing core API and the live strategic_authority_sessions table.
async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", encoder.encode(value));
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

async function db<T>(env: Env, path: string, init: RequestInit = {}): Promise<T> {
  if (!env.SUPABASE_URL || !env.SUPABASE_SERVICE_ROLE_KEY) throw new Error("DATABASE_NOT_CONFIGURED");
  const headers = new Headers(init.headers);
  headers.set("apikey", env.SUPABASE_SERVICE_ROLE_KEY);
  headers.set("Authorization", `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`);
  headers.set("Accept", "application/json");
  const response = await fetch(`${env.SUPABASE_URL.replace(/\/+$/, "")}/rest/v1/${path}`, { ...init, headers });
  const raw = await response.text();
  let parsed: unknown = null;
  if (raw) { try { parsed = JSON.parse(raw); } catch { parsed = raw; } }
  if (!response.ok) {
    console.error("Authority Assist database error", { status: response.status, path, code: (parsed as any)?.code || null });
    throw new Error("DATABASE_QUERY_FAILED");
  }
  return parsed as T;
}

async function authenticate(request: Request, env: Env): Promise<AdminRow | null> {
  const token = bearer(request);
  if (token.length < 32) return null;
  const tokenHash = await sha256Hex(token);
  const sessionQuery = new URLSearchParams({
    select: "session_id,actor_id,expires_at",
    token_hash: `eq.${tokenHash}`,
    revoked_at: "is.null",
    expires_at: `gt.${new Date().toISOString()}`,
    limit: "1",
  });
  const sessions = await db<SessionRow[]>(env, `strategic_authority_sessions?${sessionQuery}`);
  const session = sessions[0];
  if (!session) return null;
  const actorQuery = new URLSearchParams({
    select: "id,email,full_name,role",
    id: `eq.${session.actor_id}`,
    role: "eq.strategic_lead",
    limit: "1",
  });
  const actors = await db<AdminRow[]>(env, `admin?${actorQuery}`);
  return actors[0] || null;
}

function missionIdFromPath(raw: string): string | null {
  let decoded = "";
  try { decoded = decodeURIComponent(raw).trim(); } catch { return null; }
  if (!decoded || decoded.length > 160 || /[\u0000-\u001f]/.test(decoded)) return null;
  return decoded;
}

async function resolveMissionId(env: Env, identifier: string): Promise<string> {
  const resolved = await db<string>(env, "rpc/resolve_mission_id", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ p_identifier: identifier }),
  });
  if (typeof resolved !== "string" || !resolved.trim()) throw new Error("MISSION_ID_RESOLUTION_FAILED");
  return resolved;
}

async function missionDetail(env: Env, identifier: string): Promise<unknown | null> {
  const missionId = await resolveMissionId(env, identifier);
  const missionQuery = new URLSearchParams({
    select: "id,client_name,client_email,status,payment_status,payment_verified,payment_verified_at,gross_client_quote,estimated_lower,estimated_upper,created_at,workflow_mode,legs,departure_airport,destination_airport,etd,aircraft_class,pax,operator_id",
    id: `eq.${missionId}`,
    limit: "1",
  });
  const missions = await db<MissionRow[]>(env, `missions?${missionQuery}`);
  const mission = missions[0];
  if (!mission) return null;

  const documentQuery = new URLSearchParams({
    select: "id,mission_id,doc_type,file_url,compliance_score,created_at,document_event_id,expiry_date",
    mission_id: `eq.${missionId}`,
    order: "created_at.desc",
    limit: "200",
  });
  const assuranceQuery = new URLSearchParams({
    select: "id,mission_id,pillar,evidence_type,evidence_status,source_type,source_reference,valid_until,evidence_payload,verified_by,created_at",
    mission_id: `eq.${missionId}`,
    order: "created_at.desc",
    limit: "300",
  });
  const [documents, rawAssurance] = await Promise.all([
    db<Record<string, unknown>[]>(env, `mission_documents?${documentQuery}`),
    db<Record<string, any>[]>(env, `mission_assurance_evidence?${assuranceQuery}`),
  ]);
  return {
    mission,
    assurance: rawAssurance.map((item) => ({
      id: item.id, mission_id: item.mission_id, pillar: item.pillar ?? null,
      status: item.evidence_status ?? null, source_type: item.source_type ?? null,
      source_reference: item.source_reference ?? null,
      reason: typeof item.evidence_payload?.reason === "string" ? item.evidence_payload.reason : null,
      valid_until: item.valid_until ?? null, actor_id: item.verified_by ?? null, created_at: item.created_at ?? null,
    })),
    documents: documents.map((item: any) => ({
      id: item.id, mission_id: item.mission_id, document_type: item.doc_type ?? null,
      title: item.doc_type ?? null, file_name: item.file_url ? String(item.file_url).split("/").pop() : null,
      status: null, created_at: item.created_at ?? null,
    })),
  };
}

async function assurance(env: Env, identifier: string): Promise<unknown> {
  const missionId = await resolveMissionId(env, identifier);
  const query = new URLSearchParams({
    select: "id,mission_id,pillar,evidence_type,evidence_status,source_type,source_reference,valid_until,evidence_payload,verified_by,created_at",
    mission_id: `eq.${missionId}`, order: "created_at.desc", limit: "300",
  });
  const rows = await db<Record<string, any>[]>(env, `mission_assurance_evidence?${query}`);
  return { evidence: rows.map((item) => ({ ...item, status: item.evidence_status ?? null,
    reason: typeof item.evidence_payload?.reason === "string" ? item.evidence_payload.reason : null,
    actor_id: item.verified_by ?? null })) };
}

async function audit(env: Env, identifier: string): Promise<unknown> {
  const missionId = await resolveMissionId(env, identifier);
  const authorityQuery = new URLSearchParams({
    select: "id,mission_id,actor_id,action,target_type,target_id,previous_state,new_state,reason,request_id,created_at",
    mission_id: `eq.${missionId}`, order: "created_at.desc", limit: "500",
  });
  const pivotQuery = new URLSearchParams({
    select: "*", mission_id: `eq.${missionId}`, order: "evaluated_at.desc", limit: "500",
  });
  const [authorityAudit, pivots] = await Promise.all([
    db<Record<string, any>[]>(env, `strategic_authority_audit?${authorityQuery}`),
    db<Record<string, any>[]>(env, `mission_pivot_events?${pivotQuery}`),
  ]);
  return {
    authority_audit: authorityAudit.map((item) => ({ ...item, details: {
      reason: item.reason, target_type: item.target_type, target_id: item.target_id,
      previous_state: item.previous_state, new_state: item.new_state, request_id: item.request_id,
    } })),
    pivot_events: pivots.map((item) => ({ ...item,
      event_type: item.trigger_code ?? item.action_taken ?? "Pivot Event",
      created_at: item.evaluated_at ?? item.created_at ?? null,
    })),
  };
}


async function missionPayments(env: Env, identifier: string): Promise<unknown> {
  const missionId = await resolveMissionId(env, identifier);
  const [transactions, verifications, financialEvents] = await Promise.all([
    db<Record<string, unknown>[]>(env, `payment_transactions?${new URLSearchParams({ select: "*", mission_id: `eq.${missionId}`, order: "created_at.desc" })}`),
    db<Record<string, unknown>[]>(env, `payment_verifications?${new URLSearchParams({ select: "*", mission_id: `eq.${missionId}`, order: "created_at.desc" })}`),
    db<Record<string, unknown>[]>(env, `mission_financial_events?${new URLSearchParams({ select: "*", mission_id: `eq.${missionId}`, order: "created_at.desc" })}`),
  ]);
  return { transactions, verifications, financial_events: financialEvents };
}

async function recordAssurance(request: Request, env: Env, actor: AdminRow, identifier: string, requestId: string): Promise<Response> {
  const missionId = await resolveMissionId(env, identifier);
  const body = await request.json() as Record<string, any>;
  const pillars = ["PERMITS","AIRCRAFT","CREW","FUEL","PAYMENT","AUTHORITY","INFORMATION"];
  const statuses = ["UNKNOWN","SUBMITTED","PENDING","CONFIRMED","VERIFIED","REJECTED","EXPIRED","BLOCKED"];
  const sources = ["DOCUMENT_INTELLIGENCE","OPERATOR","GROUND_INTELLIGENCE","BANK_SETTLEMENT","AIRPORT_AUTHORITY","PIC","MAINTENANCE","SYSTEM","MANUAL_REVIEW"];
  if (!pillars.includes(body.pillar)) return fail(request, env, requestId, 400, "AUTHORITY_INVALID_PILLAR", "The assurance pillar is not supported.");
  if (!statuses.includes(body.status)) return fail(request, env, requestId, 400, "AUTHORITY_INVALID_STATUS", "The assurance status is not supported.");
  if (!sources.includes(body.source_type)) return fail(request, env, requestId, 400, "AUTHORITY_INVALID_SOURCE_TYPE", "The assurance source type is not supported.");
  if (typeof body.source_reference !== "string" || !body.source_reference.trim() || body.source_reference.length > 1000) return fail(request, env, requestId, 400, "AUTHORITY_INVALID_SOURCE_REFERENCE", "A valid evidence source reference is required.");
  if (typeof body.reason !== "string" || !body.reason.trim() || body.reason.length > 2000) return fail(request, env, requestId, 400, "AUTHORITY_INVALID_REASON", "A reason is required.");
  let validUntil: string | null = null;
  if (body.valid_until) {
    const date = new Date(body.valid_until);
    if (!Number.isFinite(date.getTime()) || date.getTime() <= Date.now()) return fail(request, env, requestId, 400, "AUTHORITY_INVALID_VALIDITY_PERIOD", "The evidence validity date must be in the future.");
    validUntil = date.toISOString();
  }
  if (body.evidence_payload !== undefined && (!body.evidence_payload || typeof body.evidence_payload !== "object" || Array.isArray(body.evidence_payload))) {
    return fail(request, env, requestId, 400, "AUTHORITY_INVALID_EVIDENCE_PAYLOAD", "Evidence payload must be a JSON object.");
  }
  const idempotencyKey = crypto.randomUUID();
  const inserted = await db<Record<string, unknown>[]>(env, "mission_assurance_evidence", {
    method: "POST", headers: { "Content-Type": "application/json", Prefer: "return=representation" },
    body: JSON.stringify({
      mission_id: missionId, pillar: body.pillar, evidence_type: "STRATEGIC_AUTHORITY_REVIEW",
      evidence_status: body.status, source_type: body.source_type, source_reference: body.source_reference.trim(),
      observed_at: new Date().toISOString(), valid_until: validUntil, verified_by: actor.id,
      idempotency_key: idempotencyKey,
      evidence_payload: { ...(body.evidence_payload || {}), reason: body.reason.trim(), request_id: requestId },
    }),
  });
  const row = inserted[0];
  await db(env, "strategic_authority_audit", {
    method: "POST", headers: { "Content-Type": "application/json", Prefer: "return=minimal" },
    body: JSON.stringify({
      actor_id: actor.id, mission_id: missionId, action: "MISSION_ASSURANCE_RECORDED",
      target_type: "mission_assurance_evidence", target_id: row?.id || null,
      previous_state: {}, new_state: { pillar: body.pillar, status: body.status, source_type: body.source_type, source_reference: body.source_reference.trim() },
      reason: body.reason.trim(), request_id: requestId,
    }),
  });
  return json(request, env, requestId, 201, { success: true, version: env.API_VERSION || VERSION, data: { assurance: row, message: "Operational assurance decision recorded." }, request_id: requestId });
}

async function manualSettlement(request: Request, env: Env, actor: AdminRow, identifier: string, requestId: string): Promise<Response> {
  const missionId = await resolveMissionId(env, identifier);
  const body = await request.json() as Record<string, any>;
  const currency = String(body.currency || "").toUpperCase();
  const original = Number(body.original_amount), usd = Number(body.usd_equivalent), fx = Number(body.fx_rate);
  const fxSource = String(body.fx_rate_source || "").trim(), reference = String(body.settlement_reference || "").trim();
  const evidence = String(body.evidence_reference || "").trim(), reason = String(body.reason || "").trim();
  const key = String(body.idempotency_key || "").trim(), settledAt = new Date(body.settled_at);
  if (!["USD","NGN"].includes(currency) || ![original,usd,fx].every(Number.isFinite) || original <= 0 || usd <= 0 || fx <= 0 ||
      body.fx_confirmed !== true || !fxSource || !reference || !evidence || !reason || !key || key.length > 128 ||
      !Number.isFinite(settledAt.getTime()) || settledAt.getTime() > Date.now() + 5 * 60_000) {
    return fail(request, env, requestId, 400, "AUTHORITY_INVALID_MANUAL_SETTLEMENT_INPUT", "Manual settlement fields are incomplete or invalid.");
  }
  if ((currency === "USD" && (fx !== 1 || Math.abs(original - usd) > 0.01)) ||
      (currency === "NGN" && Math.abs(Number((original / fx).toFixed(2)) - usd) > 0.01)) {
    return fail(request, env, requestId, 400, "AUTHORITY_FX_CALCULATION_MISMATCH", "The entered FX conversion does not reconcile.");
  }
  const result = await db<unknown>(env, "rpc/authority_manual_settlement", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      p_mission_id: missionId, p_actor_id: actor.id, p_currency: currency,
      p_original_amount: original, p_usd_equivalent: usd, p_fx_rate: fx, p_fx_rate_source: fxSource,
      p_fx_confirmed: true, p_settlement_reference: reference, p_evidence_reference: evidence,
      p_settled_at: settledAt.toISOString(), p_reason: reason, p_idempotency_key: key,
    }),
  });
  return json(request, env, requestId, 201, { success: true, version: env.API_VERSION || VERSION,
    data: { settlement: result, message: "Manual settlement submitted for authoritative database processing.", mission_activation: false }, request_id: requestId });
}

async function verifySettlement(request: Request, env: Env, requestId: string): Promise<Response> {
  const body = await request.json() as Record<string, any>;
  const identifier = typeof body.mission_id === "string" ? body.mission_id : "";
  const evidenceId = typeof body.bank_evidence_id === "string" ? body.bank_evidence_id : "";
  const amount = Number(body.actual_settled_amount);
  if (!identifier || !UUID_RE.test(evidenceId) || !Number.isFinite(amount) || amount <= 0) {
    return fail(request, env, requestId, 400, "AUTHORITY_INVALID_SETTLEMENT_INPUT", "Mission ID, bank evidence UUID and positive settled amount are required.");
  }
  const missionId = await resolveMissionId(env, identifier);
  const result = await db<unknown>(env, "rpc/verify_strategic_authority_settlement", {
    method: "POST", headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ p_mission_id: missionId, p_bank_evidence_id: evidenceId, p_actual_settled_amount: amount }),
  });
  return ok(request, env, requestId, { verification: result, message: "Bank settlement verification submitted." });
}

async function settlementQueue(env: Env): Promise<unknown> {
  const transactionQuery = new URLSearchParams({
    select: "id,title,cur,amount_raw,amount_formatted,status,type,created_at,mission_id,bank_evidence_id,payment_purpose",
    type: "eq.INBOUND", order: "created_at.desc", limit: String(MAX_QUEUE_SIZE),
  });
  const transactions = await db<TransactionRow[]>(env, `payment_transactions?${transactionQuery}`);

  const evidenceIds = [...new Set(transactions.map((row: any) => row.bank_evidence_id).filter(Boolean))] as string[];
  let bankEvidence: Record<string, unknown>[] = [];
  if (evidenceIds.length) {
    const evidenceQuery = new URLSearchParams({
      select: "id,provider_code,external_transaction_id,provider_reference,bank_reference,source_bank_name,source_account_name,source_account_number_masked,destination_bank_name,destination_account_number_masked,amount,currency,transaction_status,initiated_at,occurred_at,settled_at,payload_hash",
      id: `in.(${evidenceIds.join(",")})`, transaction_status: "eq.SETTLED",
    });
    bankEvidence = await db<Record<string, unknown>[]>(env, `bank_transaction_evidence?${evidenceQuery}`);
  }

  // Resolve every transaction-linked mission regardless of payment_verified.
  // Also retain the ordinary unverified mission queue. Never fabricate IDs.
  const linkedMissionIds = [...new Set(transactions.map((row) => row.mission_id).filter((id): id is string => !!id && id.trim().length > 0 && id.length <= 160 && !/[\u0000-\u001f]/.test(id)))];
  const missionSelect = "id,client_name,client_email,status,payment_status,payment_verified,payment_verified_at,gross_client_quote,estimated_lower,estimated_upper,created_at";
  const linkedMissionFilter = `in.(${linkedMissionIds.map((id) => JSON.stringify(id)).join(",")})`;
  const linkedMissions = linkedMissionIds.length
    ? await db<MissionRow[]>(env, `missions?${new URLSearchParams({ select: missionSelect, id: linkedMissionFilter, limit: String(MAX_QUEUE_SIZE) })}`)
    : [];
  const unverifiedMissions = await db<MissionRow[]>(env, `missions?${new URLSearchParams({
    select: missionSelect, payment_verified: "eq.false", order: "created_at.desc", limit: String(MAX_QUEUE_SIZE),
  })}`);
  const byId = new Map<string, MissionRow>();
  for (const mission of [...linkedMissions, ...unverifiedMissions]) byId.set(mission.id, mission);
  return {
    transactions,
    bank_evidence: bankEvidence,
    missions: [...byId.values()],
    unresolved_mission_ids: [...new Set(transactions.map((row) => row.mission_id).filter((id): id is string => !id || !id.trim() || id.length > 160 || /[\u0000-\u001f]/.test(id)))],
  };
}

async function isStrategicAuthority(env: Env, actor: AdminRow): Promise<boolean> {
  const query = new URLSearchParams({
    select: "auth_user_id",
    auth_user_id: `eq.${actor.id}`,
    authority_code: "eq.STRATEGIC_AUTHORITY",
    status: "eq.ACTIVE",
    limit: "1",
  });
  const rows = await db<Array<{ auth_user_id: string }>>(env, `icc_authority_principals?${query}`);
  return rows.length === 1;
}

function newAccessCode(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(18));
  return Array.from(bytes, (value) => value.toString(16).padStart(2, "0")).join("").toUpperCase();
}

async function authAdminRequest(env: Env, path: string, init: RequestInit): Promise<any> {
  const headers = new Headers(init.headers);
  headers.set("apikey", env.SUPABASE_SERVICE_ROLE_KEY);
  headers.set("Authorization", `Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`);
  headers.set("Content-Type", "application/json");
  const response = await fetch(`${env.SUPABASE_URL.replace(/\\/+$/, "")}/auth/v1/${path}`, { ...init, headers });
  const raw = await response.text();
  let payload: any = null;
  if (raw) { try { payload = JSON.parse(raw); } catch { payload = null; } }
  if (!response.ok) {
    console.error("ICC Auth Admin request failed", { status: response.status, path, code: payload?.code || payload?.msg || null });
    throw new Error("ICC_AUTH_USER_PROVISIONING_FAILED");
  }
  return payload;
}

async function createOperationsLead(
  request: Request,
  env: Env,
  actor: AdminRow,
  requestId: string,
): Promise<Response> {
  if (!(await isStrategicAuthority(env, actor))) {
    return fail(request, env, requestId, 403, "STRATEGIC_AUTHORITY_REQUIRED",
      "Only the active Strategic Authority principal may appoint an ICC Operations Lead.");
  }

  const body = await request.json() as Record<string, unknown>;
  const email = typeof body.email === "string" ? body.email.trim().toLowerCase() : "";
  const displayName = typeof body.display_name === "string" ? body.display_name.trim() : "";
  const baseIcao = typeof body.base_icao === "string" ? body.base_icao.trim().toUpperCase() : "";
  const preferredLanguage = typeof body.preferred_language === "string" ? body.preferred_language.trim() : "en";
  const regionId = typeof body.region_id === "string" && body.region_id.trim() ? body.region_id.trim() : null;

  if (!/^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$/.test(email) || email.length > 254 ||
      !displayName || displayName.length > 160 ||
      !/^[A-Z0-9]{4}$/.test(baseIcao) ||
      preferredLanguage.length > 12 ||
      (regionId && !UUID_RE.test(regionId))) {
    return fail(request, env, requestId, 400, "ICC_OPERATIONS_LEAD_INPUT_INVALID",
      "Provide a valid email, display name, four-character uppercase base ICAO, optional region UUID, and language code.");
  }

  const accessCode = newAccessCode();
  const accessCodeHash = await sha256Hex(accessCode);
  const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
  let authUserId: string | null = null;

  try {
    const inviteUrl = new URL("invite", `${env.SUPABASE_URL.replace(/\\/+$/, "")}/auth/v1/`);
    if (env.ICC_INVITE_REDIRECT_URL) inviteUrl.searchParams.set("redirect_to", env.ICC_INVITE_REDIRECT_URL);
    const authUser = await authAdminRequest(env, inviteUrl.pathname.replace(/^\\/auth\\/v1\\//, "") + inviteUrl.search, {
      method: "POST",
      body: JSON.stringify({ email, data: { full_name: displayName, icc_role: "OPERATIONS_LEAD" } }),
    });
    authUserId = typeof authUser?.id === "string" ? authUser.id : typeof authUser?.user?.id === "string" ? authUser.user.id : null;
    if (!authUserId || !UUID_RE.test(authUserId)) throw new Error("ICC_AUTH_USER_ID_MISSING");

    const identity = await db<Record<string, unknown>>(env, "rpc/icc_create_staff_invitation", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        p_auth_user_id: authUserId,
        p_base_icao: baseIcao,
        p_authority_code: "OL",
        p_role_code: "OPERATIONS_LEAD",
        p_display_name: displayName,
        p_preferred_language: preferredLanguage || "en",
        p_region_id: regionId,
        p_access_code_hash: accessCodeHash,
        p_expires_at: expiresAt,
        p_actor_user_id: actor.id,
      }),
    });

    const staffId = typeof identity?.staff_id === "string" ? identity.staff_id : null;
    if (!staffId) throw new Error("ICC_STAFF_IDENTITY_NOT_CREATED");

    try {
      await db(env, "icc_staff_auth_events", {
        method: "POST",
        headers: { Prefer: "return=minimal" },
        body: JSON.stringify({
          staff_id: staffId,
          auth_user_id: authUserId,
          event_type: "INVITATION_CREATED",
          success: true,
          reason_code: "STRATEGIC_AUTHORITY_APPOINTMENT",
          user_agent: request.headers.get("User-Agent") || null,
          metadata: { role_code: "OPERATIONS_LEAD", authority_code: "OL", request_id: requestId },
        }),
      });
    } catch (eventError) {
      console.error("ICC staff invitation audit event could not be recorded", { requestId });
    }

    return json(request, env, requestId, 201, {
      success: true,
      version: env.API_VERSION || VERSION,
      data: {
        staff_id: staffId,
        auth_user_id: authUserId,
        icc_code: identity.icc_code,
        authority_code: "OL",
        role_code: "OPERATIONS_LEAD",
        account_status: "INVITED",
        expires_at: expiresAt,
        access_code: accessCode,
        access_code_delivery: "Return once to the authorised Strategic Authority client for secure hand-off.",
      },
      request_id: requestId,
    });
  } catch (error) {
    if (authUserId) {
      try { await authAdminRequest(env, `admin/users/${authUserId}`, { method: "DELETE" }); }
      catch { console.error("ICC Auth rollback failed after invitation creation error", { requestId, authUserId }); }
    }
    console.error("ICC Operations Lead appointment failed", {
      requestId,
      code: error instanceof Error ? error.message : "UNKNOWN",
    });
    return fail(request, env, requestId, 503, "ICC_OPERATIONS_LEAD_CREATION_FAILED",
      "The Operations Lead identity and invitation could not be completed. No partial staff appointment should be treated as active.");
  }
}

async function proxyCore(request: Request, env: Env, requestId: string): Promise<Response> {
  if (!env.AUTHORITY_CORE_URL) throw new Error("CORE_API_NOT_CONFIGURED");
  const incoming = new URL(request.url);
  const target = new URL(incoming.pathname + incoming.search, env.AUTHORITY_CORE_URL);
  const headers = new Headers(request.headers);
  headers.delete("Host");
  headers.set("X-Request-ID", requestId);
  const upstream = await fetch(new Request(target.toString(), {
    method: request.method, headers, body: ["GET", "HEAD"].includes(request.method) ? undefined : request.body,
    redirect: "manual",
  }));
  const responseHeaders = new Headers(upstream.headers);
  responseHeaders.set("X-Request-ID", upstream.headers.get("X-Request-ID") || requestId);
  responseHeaders.set("X-Authority-Assist-Version", VERSION);
  responseHeaders.set("Cache-Control", "no-store");
  const origin = request.headers.get("Origin");
  const allowed = (env.ALLOWED_ORIGINS || "").split(",").map((x) => x.trim()).filter(Boolean);
  if (origin && allowed.includes(origin)) {
    responseHeaders.set("Access-Control-Allow-Origin", origin);
    responseHeaders.set("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    responseHeaders.set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Request-ID");
    responseHeaders.set("Vary", "Origin");
  }
  return new Response(upstream.body, { status: upstream.status, statusText: upstream.statusText, headers: responseHeaders });
}

async function handle(request: Request, env: Env): Promise<Response> {
  const requestId = request.headers.get("X-Request-ID") || crypto.randomUUID();
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, "") || "/";
  const origin = request.headers.get("Origin");
  const allowed = (env.ALLOWED_ORIGINS || "").split(",").map((x) => x.trim()).filter(Boolean);

  if (origin && !allowed.includes(origin)) return fail(request, env, requestId, 403, "ORIGIN_NOT_ALLOWED", "This browser origin is not permitted.");
  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: requestHeaders(request, env, requestId) });

  // Authentication lifecycle belongs exclusively to the canonical Authority API.
  // Assist may validate an existing Authority bearer session for supplemental routes,
  // but it must never become a login/logout endpoint or an authentication façade.
  if (path === "/v1/authority/login" || path === "/v1/authority/logout") {
    return fail(request, env, requestId, 410, "AUTHORITY_CORE_DIRECT_REQUIRED",
      "Use the canonical Strategic Authority API for login and logout. Assist only supports supplemental authenticated operations.");
  }

  if (request.method === "GET" && path === "/health") {
    return ok(request, env, requestId, { service: "15D Wings Authority Assist API", status: "healthy", version: VERSION, timestamp: new Date().toISOString() });
  }
  if (request.method === "POST" && path === "/v1/icc/staff/operations-leads") {
    let actor: AdminRow | null;
    try { actor = await authenticate(request, env); }
    catch { return fail(request, env, requestId, 503, "AUTHORITY_SESSION_CHECK_FAILED", "The Strategic Authority session could not be validated."); }
    if (!actor) return fail(request, env, requestId, 401, "AUTHORITY_UNAUTHORIZED", "A valid Strategic Authority Core session is required.");
    try { return await createOperationsLead(request, env, actor, requestId); }
    catch (error) {
      console.error("ICC Operations Lead route failed", { requestId, code: error instanceof Error ? error.message : "UNKNOWN" });
      return fail(request, env, requestId, 503, "ICC_OPERATIONS_LEAD_CREATION_FAILED", "The Operations Lead appointment could not be completed.");
    }
  }


  if (request.method === "GET" && path === "/v1/authority/settlements") {
    let actor: AdminRow | null;
    try { actor = await authenticate(request, env); }
    catch { return fail(request, env, requestId, 503, "AUTHORITY_SESSION_CHECK_FAILED", "The Strategic Authority session could not be validated."); }
    if (!actor) return fail(request, env, requestId, 401, "AUTHORITY_UNAUTHORIZED", "A valid Strategic Authority session is required.");
    try { return ok(request, env, requestId, await settlementQueue(env)); }
    catch { return fail(request, env, requestId, 503, "AUTHORITY_SETTLEMENT_LOOKUP_FAILED", "The settlement queue could not be assembled from the current transaction and mission records."); }
  }

  if (request.method === "POST" && path === "/v1/authority/settlements/verify") {
    let actor: AdminRow | null;
    try { actor = await authenticate(request, env); }
    catch { return fail(request, env, requestId, 503, "AUTHORITY_SESSION_CHECK_FAILED", "The Strategic Authority session could not be validated."); }
    if (!actor) return fail(request, env, requestId, 401, "AUTHORITY_UNAUTHORIZED", "A valid Strategic Authority session is required.");
    try { return await verifySettlement(request, env, requestId); }
    catch (error) {
      console.error("Authority Assist settlement verification failed", { requestId, code: error instanceof Error ? error.message : "UNKNOWN" });
      return fail(request, env, requestId, 400, "AUTHORITY_SETTLEMENT_VERIFICATION_FAILED", "The bank settlement could not be verified. Check the mission and settled evidence.");
    }
  }

  const missionRoute = path.match(/^\/v1\/authority\/missions\/([^/]+)(?:\/(payments\/manual-settlement|payments|assurance|readiness|audit))?$/);
  if (missionRoute && (request.method === "GET" || request.method === "POST")) {
    let actor: AdminRow | null;
    try { actor = await authenticate(request, env); }
    catch { return fail(request, env, requestId, 503, "AUTHORITY_SESSION_CHECK_FAILED", "The Strategic Authority session could not be validated."); }
    if (!actor) return fail(request, env, requestId, 401, "AUTHORITY_UNAUTHORIZED", "A valid Strategic Authority session is required.");
    const identifier = missionIdFromPath(missionRoute[1]);
    if (!identifier) return fail(request, env, requestId, 400, "AUTHORITY_INVALID_MISSION_ID", "The mission identifier is malformed.");
    const resource = missionRoute[2] || "";
    try {
      if (request.method === "GET" && resource === "payments") return ok(request, env, requestId, await missionPayments(env, identifier));
      if (request.method === "GET" && resource === "assurance") return ok(request, env, requestId, await assurance(env, identifier));
      if (request.method === "GET" && resource === "audit") return ok(request, env, requestId, await audit(env, identifier));
      if (request.method === "GET" && resource === "readiness") return ok(request, env, requestId, {
        readiness: {
          status: "NOT_COMPUTED",
          code: "AUTHORITY_READINESS_ENGINE_NOT_CONFIGURED",
          explanation: "No authoritative readiness calculation function is installed in the connected database. No readiness or activation approval is inferred.",
        },
        activation_authorized: false,
      });
      if (request.method === "GET" && !resource) {
        const data = await missionDetail(env, identifier);
        if (!data) return fail(request, env, requestId, 404, "AUTHORITY_MISSION_NOT_FOUND", "No mission matches the supplied mission identifier.");
        return ok(request, env, requestId, data);
      }
      if (request.method === "POST" && resource === "assurance") return await recordAssurance(request, env, actor, identifier, requestId);
      if (request.method === "POST" && resource === "payments/manual-settlement") return await manualSettlement(request, env, actor, identifier, requestId);
    } catch (error) {
      console.error("Authority Assist mission operation failed", { requestId, resource, code: error instanceof Error ? error.message : "UNKNOWN" });
      return fail(request, env, requestId, 400, "AUTHORITY_MISSION_OPERATION_FAILED", "The requested mission operation could not be completed. Check the mission identifier and operation inputs.");
    }
  }

  const dataMatch = path.match(/^\/v1\/authority-data\/missions\/([^/]+)(?:\/(assurance|audit))?$/);
  if (dataMatch && request.method === "GET") {
    let actor: AdminRow | null;
    try { actor = await authenticate(request, env); }
    catch { return fail(request, env, requestId, 503, "AUTHORITY_SESSION_CHECK_FAILED", "The Strategic Authority session could not be validated."); }
    if (!actor) return fail(request, env, requestId, 401, "AUTHORITY_UNAUTHORIZED", "A valid Strategic Authority session is required.");
    const missionId = missionIdFromPath(dataMatch[1]);
    if (!missionId) return fail(request, env, requestId, 400, "AUTHORITY_INVALID_MISSION_ID", "The mission identifier is malformed.");
    try {
      const resource = dataMatch[2];
      if (resource === "assurance") return ok(request, env, requestId, await assurance(env, missionId));
      if (resource === "audit") return ok(request, env, requestId, await audit(env, missionId));
      const data = await missionDetail(env, missionId);
      if (!data) return fail(request, env, requestId, 404, "AUTHORITY_MISSION_NOT_FOUND", "No mission matches the supplied mission identifier.");
      return ok(request, env, requestId, data);
    } catch {
      return fail(request, env, requestId, 503, "AUTHORITY_DATA_LOOKUP_FAILED", "The requested mission data could not be retrieved.");
    }
  }

  if (path.startsWith("/v1/authority/")) {
    try { return await proxyCore(request, env, requestId); }
    catch { return fail(request, env, requestId, 502, "AUTHORITY_CORE_UNAVAILABLE", "The core Strategic Authority API could not be reached."); }
  }

  return fail(request, env, requestId, 404, "ROUTE_NOT_FOUND", "The requested Authority Assist route does not exist.");
}

export default { fetch: handle };
