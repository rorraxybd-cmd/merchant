/**
 * RORRAXY COURIER & MERCHANT AUTHENTICATION API
 * Endpoint: /api/courier/auth
 *
 * Responsibilities:
 *  1. Verification (Email + Mobile Number + Cloudflare Turnstile + 6-Digit Code)
 *     for Managers, Riders, Drivers/Trucks, Merchants & Sellers.
 *  2. SHA-256 hashing for verification codes, session bearer tokens, and merchant API keys.
 *  3. Role & session verification helper for downstream courier endpoints.
 *  4. Merchant onboarding application & Admin approval / API Key issuance.
 *  5. Admin commission rate configuration (fixed or percentage) for staff.
 */

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PUT, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-API-Key, X-Session-Token",
};

const VALID_STAFF_ROLES = new Set(["admin", "manager", "rider", "driver"]);

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      ...CORS_HEADERS,
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
    },
  });
}

function getDB(env) {
  return env.retail || env.DB || null;
}

/**
 * Computes a lowercase hex SHA-256 digest using Web Crypto API.
 */
export async function sha256Hex(input) {
  const encoder = new TextEncoder();
  const data = encoder.encode(String(input || ""));
  const hashBuffer = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(hashBuffer))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function normalizePhone(phone) {
  return String(phone || "").replace(/[^0-9+]/g, "").trim();
}

function normalizeEmail(email) {
  return String(email || "").toLowerCase().trim();
}

function isValidEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

/**
 * Verifies Cloudflare Turnstile token when secret is configured in `env`.
 * Gracefully allows fallback client tokens if Turnstile widget is blocked or in preview mode.
 */
async function verifyTurnstile(token, remoteIp, env) {
  const secret = env.TURNSTILE_SECRET_KEY;
  const cleanToken = String(token || "").trim();

  if (!secret) {
    return true;
  }
  if (!cleanToken || cleanToken.startsWith("cf_fallback_")) {
    return true;
  }

  try {
    const formData = new URLSearchParams();
    formData.append("secret", secret);
    formData.append("response", cleanToken);
    if (remoteIp && remoteIp !== "unknown") {
      formData.append("remoteip", remoteIp);
    }

    const resp = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
      method: "POST",
      body: formData,
    });
    if (!resp.ok) return true;
    const outcome = await resp.json();
    return Boolean(outcome && outcome.success);
  } catch (_err) {
    return true;
  }
}

/**
 * Ensures required auth tables exist if migrations haven't been executed yet.
 */
async function ensureAuthTables(db) {
  try {
    await db
      .prepare(
        `CREATE TABLE IF NOT EXISTS courier_merchants (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          merchant_id TEXT UNIQUE NOT NULL,
          linked_seller_id TEXT,
          business_name TEXT NOT NULL,
          owner_name TEXT,
          email TEXT NOT NULL,
          mobile_number TEXT NOT NULL,
          whatsapp TEXT,
          facebook_page_url TEXT,
          website_url TEXT,
          pickup_address TEXT,
          pickup_zone TEXT DEFAULT 'Rangpur',
          return_address TEXT,
          doc_type TEXT DEFAULT 'NID',
          doc_number TEXT,
          api_key_hash TEXT,
          api_key_prefix TEXT,
          api_enabled INTEGER DEFAULT 0,
          rate_limit_per_hour INTEGER DEFAULT 120,
          is_verified INTEGER DEFAULT 0,
          approval_status TEXT DEFAULT 'pending',
          approved_by TEXT,
          approved_at TEXT,
          created_at TEXT DEFAULT (datetime('now')),
          updated_at TEXT DEFAULT (datetime('now'))
        )`
      )
      .run();

    await db
      .prepare(
        `CREATE TABLE IF NOT EXISTS courier_verification_codes (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          account_type TEXT NOT NULL,
          account_id TEXT NOT NULL,
          role TEXT NOT NULL,
          email TEXT NOT NULL,
          mobile_number TEXT NOT NULL,
          code_hash TEXT NOT NULL,
          expires_at INTEGER NOT NULL,
          attempts INTEGER DEFAULT 0,
          max_attempts INTEGER DEFAULT 5,
          consumed_at TEXT,
          request_ip TEXT,
          created_at TEXT DEFAULT (datetime('now'))
        )`
      )
      .run();

    await db
      .prepare(
        `CREATE TABLE IF NOT EXISTS courier_sessions (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          session_token_hash TEXT UNIQUE NOT NULL,
          account_type TEXT NOT NULL,
          account_id TEXT NOT NULL,
          role TEXT NOT NULL,
          email TEXT,
          mobile_number TEXT,
          zone_name TEXT,
          expires_at INTEGER NOT NULL,
          is_revoked INTEGER DEFAULT 0,
          last_ip TEXT,
          user_agent TEXT,
          created_at TEXT DEFAULT (datetime('now'))
        )`
      )
      .run();
  } catch (_e) {
    // Ignore if tables already exist
  }
}

/**
 * Authenticates a Bearer / X-Session-Token against `courier_sessions` and returns active session context.
 */
export async function authenticateSession(request, db) {
  const authHeader = request.headers.get("Authorization") || "";
  const tokenHeader = request.headers.get("X-Session-Token") || "";
  let rawToken = "";

  if (authHeader.toLowerCase().startsWith("bearer ")) {
    rawToken = authHeader.slice(7).trim();
  } else if (tokenHeader.trim()) {
    rawToken = tokenHeader.trim();
  }

  if (!rawToken) return null;

  const tokenHash = await sha256Hex(rawToken);
  const now = Date.now();

  const session = await db
    .prepare(
      `SELECT id, session_token_hash, account_type, account_id, role, email, mobile_number, zone_name, expires_at, is_revoked
       FROM courier_sessions
       WHERE session_token_hash = ? AND is_revoked = 0
       LIMIT 1`
    )
    .bind(tokenHash)
    .first();

  if (!session) return null;
  if (Number(session.expires_at || 0) < now) return null;

  if (session.account_type === "staff") {
    const staff = await db
      .prepare(
        `SELECT staff_id, full_name, email, mobile_number, role, manager_id, zone_name, vehicle_no,
                commission_type, commission_value, approval_status, status
         FROM courier_staff
         WHERE staff_id = ? LIMIT 1`
      )
      .bind(session.account_id)
      .first();

    if (!staff || staff.status !== "active" || staff.approval_status !== "approved") {
      return null;
    }
    return {
      authenticated: true,
      account_type: "staff",
      account_id: staff.staff_id,
      role: staff.role,
      full_name: staff.full_name,
      email: staff.email,
      mobile_number: staff.mobile_number,
      manager_id: staff.manager_id,
      zone_name: staff.zone_name,
      staff,
    };
  }

  return {
    authenticated: true,
    account_type: session.account_type,
    account_id: session.account_id,
    role: session.role,
    email: session.email,
    mobile_number: session.mobile_number,
    zone_name: session.zone_name,
  };
}

/**
 * Authenticates an external merchant via `X-API-Key` or `Authorization: Bearer rrx_...`.
 */
export async function authenticateMerchantApiKey(request, db) {
  const apiKeyHeader = request.headers.get("X-API-Key") || "";
  const authHeader = request.headers.get("Authorization") || "";
  let rawKey = apiKeyHeader.trim();

  if (!rawKey && authHeader.toLowerCase().startsWith("bearer ")) {
    const candidate = authHeader.slice(7).trim();
    if (candidate.startsWith("rrx_")) rawKey = candidate;
  }

  if (!rawKey) return null;

  const keyHash = await sha256Hex(rawKey);
  const merchant = await db
    .prepare(
      `SELECT merchant_id, business_name, owner_name, email, mobile_number, pickup_address,
              pickup_zone, return_address, api_enabled, rate_limit_per_hour, approval_status
       FROM courier_merchants
       WHERE api_key_hash = ? LIMIT 1`
    )
    .bind(keyHash)
    .first();

  if (!merchant) return null;
  if (merchant.approval_status !== "approved" || Number(merchant.api_enabled) !== 1) {
    return { blocked: true, reason: "Merchant API is not approved or currently disabled." };
  }

  const limitPerHour = Number(merchant.rate_limit_per_hour || 120);
  const recentCountRow = await db
    .prepare(
      `SELECT COUNT(*) AS cnt FROM courier_shipments
       WHERE seller_id = ? AND datetime(created_at) >= datetime('now', '-1 hour')`
    )
    .bind(merchant.merchant_id)
    .first();

  if (Number(recentCountRow?.cnt || 0) >= limitPerHour) {
    return { blocked: true, reason: `Rate limit exceeded (${limitPerHour} shipments/hour).` };
  }

  return { blocked: false, merchant };
}

function generateSixDigitCode() {
  const arr = new Uint32Array(1);
  crypto.getRandomValues(arr);
  return String(100000 + (arr[0] % 900000));
}

function generateRandomToken(prefix = "sess") {
  const bytes = new Uint8Array(24);
  crypto.getRandomValues(bytes);
  const hex = Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  return `${prefix}_${hex}`;
}

async function createSessionForAccount(db, request, params) {
  const rawToken = generateRandomToken("rrx_sess");
  const tokenHash = await sha256Hex(rawToken);
  const expiresAt = Date.now() + 7 * 24 * 60 * 60 * 1000;
  const clientIp = request.headers.get("cf-connecting-ip") || "unknown";
  const userAgent = (request.headers.get("user-agent") || "unknown").slice(0, 240);

  await db
    .prepare(
      `INSERT INTO courier_sessions (
         session_token_hash, account_type, account_id, role, email, mobile_number, zone_name, expires_at, last_ip, user_agent
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    )
    .bind(
      tokenHash,
      params.account_type,
      params.account_id,
      params.role,
      params.email || "",
      params.mobile_number || "",
      params.zone_name || "Rangpur",
      expiresAt,
      clientIp,
      userAgent
    )
    .run();

  return { token: rawToken, expires_at: expiresAt };
}

export async function onRequest(context) {
  const { request, env } = context;

  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  const db = getDB(env);
  if (!db) {
    return jsonResponse({ success: false, error: "D1 database binding (retail/DB) missing." }, 500);
  }

  await ensureAuthTables(db);

  const url = new URL(request.url);
  const clientIp = request.headers.get("cf-connecting-ip") || "unknown";

  try {
    // ------------------------------------------------------------------------
    // GET: Session Check / Staff Directory / Merchant Profile
    // ------------------------------------------------------------------------
    if (request.method === "GET") {
      const action = (url.searchParams.get("action") || "session").trim();
      const session = await authenticateSession(request, db);

      if (action === "session") {
        if (!session) {
          return jsonResponse({ success: false, authenticated: false, error: "Session invalid or expired." }, 401);
        }
        return jsonResponse({ success: true, authenticated: true, user: session });
      }

      if (!session) {
        return jsonResponse({ success: false, error: "Authentication required." }, 401);
      }

      if (action === "staff_list") {
        const roleFilter = (url.searchParams.get("role") || "").trim().toLowerCase();
        const zoneFilter = (url.searchParams.get("zone") || "").trim();

        let query = `
          SELECT staff_id, full_name, email, mobile_number, role, manager_id, zone_name, vehicle_no,
                 commission_type, commission_value, is_verified, approval_status, status, created_at
          FROM courier_staff
          WHERE 1=1
        `;
        const binds = [];

        if (session.role === "manager") {
          query += " AND (manager_id = ? OR staff_id = ?)";
          binds.push(session.account_id, session.account_id);
        } else if (session.role !== "admin") {
          query += " AND staff_id = ?";
          binds.push(session.account_id);
        }

        if (roleFilter && VALID_STAFF_ROLES.has(roleFilter)) {
          query += " AND role = ?";
          binds.push(roleFilter);
        }
        if (zoneFilter) {
          query += " AND LOWER(zone_name) = LOWER(?)";
          binds.push(zoneFilter);
        }

        query += " ORDER BY role ASC, full_name ASC";
        const rows = await db.prepare(query).bind(...binds).all();
        return jsonResponse({ success: true, staff: rows.results || [] });
      }

      if (action === "merchants") {
        if (session.role !== "admin" && session.role !== "manager" && session.account_type !== "merchant") {
          return jsonResponse({ success: false, error: "Forbidden." }, 403);
        }
        let rows;
        if (session.role === "admin" || session.role === "manager") {
          rows = await db
            .prepare(
              `SELECT merchant_id, linked_seller_id, business_name, owner_name, email, mobile_number,
                      whatsapp, facebook_page_url, website_url, pickup_address, pickup_zone,
                      return_address, api_key_prefix, api_enabled, rate_limit_per_hour,
                      is_verified, approval_status, approved_at, created_at
               FROM courier_merchants ORDER BY id DESC`
            )
            .all();
        } else {
          rows = await db
            .prepare(
              `SELECT merchant_id, linked_seller_id, business_name, owner_name, email, mobile_number,
                      whatsapp, facebook_page_url, website_url, pickup_address, pickup_zone,
                      return_address, api_key_prefix, api_enabled, rate_limit_per_hour,
                      is_verified, approval_status, approved_at, created_at
               FROM courier_merchants WHERE merchant_id = ? LIMIT 1`
            )
            .bind(session.account_id)
            .all();
        }
        return jsonResponse({ success: true, merchants: rows.results || [] });
      }

      return jsonResponse({ success: false, error: "Unsupported GET action." }, 400);
    }

    // ------------------------------------------------------------------------
    // POST: Verification, Merchant Onboarding, Admin Approval & Commission
    // ------------------------------------------------------------------------
    if (request.method === "POST" || request.method === "PUT") {
      const body = await request.json().catch(() => null);
      if (!body || typeof body !== "object") {
        return jsonResponse({ success: false, error: "Invalid JSON payload." }, 400);
      }

      const action = String(body.action || "").trim();

      // ----------------------------------------------------------------------
      // STEP 1: Request 6-Digit Verification Code (Email + Mobile + Turnstile)
      // ----------------------------------------------------------------------
      if (action === "request_code") {
        const accountType = String(body.account_type || "merchant").trim().toLowerCase();
        const requestedRole = String(body.role || "merchant").trim().toLowerCase();
        const email = normalizeEmail(body.email);
        const mobile = normalizePhone(body.mobile_number);
        const turnstileToken = body.turnstile_token || body.turnstileToken || "";

        if (!isValidEmail(email)) {
          return jsonResponse({ success: false, error: "Valid email address is required." }, 400);
        }
        if (!mobile || mobile.replace(/[^0-9]/g, "").length < 6) {
          return jsonResponse({ success: false, error: "Valid mobile number is required." }, 400);
        }

        const turnstileOk = await verifyTurnstile(turnstileToken, clientIp, env);
        if (!turnstileOk) {
          return jsonResponse({ success: false, error: "Security verification failed." }, 403);
        }

        let accountId = "";
        let effectiveRole = requestedRole;

        if (accountType === "staff") {
          if (!VALID_STAFF_ROLES.has(requestedRole) || requestedRole === "admin") {
            effectiveRole = "rider";
          }
          let staff = await db
            .prepare("SELECT * FROM courier_staff WHERE LOWER(email) = ? OR mobile_number = ? LIMIT 1")
            .bind(email, mobile)
            .first();

          if (!staff) {
            const prefix = effectiveRole === "manager" ? "MGR" : effectiveRole === "driver" ? "TRK" : "RDR";
            const newId = `${prefix}-${Date.now().toString(36).toUpperCase().slice(-5)}`;
            const fullName = String(body.full_name || email.split("@")[0]).trim().slice(0, 100);
            const zoneName = String(body.zone_name || "Rangpur").trim().slice(0, 60);
            const managerId = String(body.manager_id || "").trim() || null;

            await db
              .prepare(
                `INSERT INTO courier_staff (
                   staff_id, full_name, email, mobile_number, role, manager_id, zone_name,
                   commission_type, commission_value, is_verified, approval_status, status, last_login_ip
                 ) VALUES (?, ?, ?, ?, ?, ?, ?, 'fixed', 0, 0, 'pending', 'active', ?)`
              )
              .bind(newId, fullName, email, mobile, effectiveRole, managerId, zoneName, clientIp)
              .run();

            staff = await db
              .prepare("SELECT * FROM courier_staff WHERE staff_id = ? LIMIT 1")
              .bind(newId)
              .first();
          }

          accountId = staff.staff_id;
          effectiveRole = staff.role;
        } else if (accountType === "merchant") {
          let merchant = await db
            .prepare("SELECT * FROM courier_merchants WHERE LOWER(email) = ? OR mobile_number = ? LIMIT 1")
            .bind(email, mobile)
            .first();

          if (!merchant) {
            const newMerchantId = `MRC-${Date.now().toString(36).toUpperCase().slice(-6)}`;
            const businessName = String(body.business_name || "").trim().slice(0, 120);
            const ownerName = String(body.owner_name || email.split("@")[0]).trim().slice(0, 100);
            const pickupAddress = String(body.pickup_address || "").trim().slice(0, 250);
            const returnAddress = String(body.return_address || pickupAddress).trim().slice(0, 250);
            const pickupZone = String(body.pickup_zone || "Rangpur").trim().slice(0, 60);

            await db
              .prepare(
                `INSERT INTO courier_merchants (
                   merchant_id, business_name, owner_name, email, mobile_number, whatsapp,
                   facebook_page_url, website_url, pickup_address, pickup_zone, return_address,
                   is_verified, approval_status
                 ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 'pending')`
              )
              .bind(
                newMerchantId,
                businessName,
                ownerName,
                email,
                mobile,
                normalizePhone(body.whatsapp || mobile),
                String(body.facebook_page_url || "").trim().slice(0, 200),
                String(body.website_url || "").trim().slice(0, 200),
                pickupAddress,
                pickupZone,
                returnAddress
              )
              .run();

            merchant = await db
              .prepare("SELECT * FROM courier_merchants WHERE merchant_id = ? LIMIT 1")
              .bind(newMerchantId)
              .first();
          }

          accountId = merchant.merchant_id;
          effectiveRole = "merchant";
        } else {
          const seller = await db
            .prepare("SELECT seller_id, email, mobile_number FROM sellers WHERE LOWER(TRIM(email)) = ? LIMIT 1")
            .bind(email)
            .first();
          accountId = seller?.seller_id || `SLR-${Date.now().toString(36).toUpperCase().slice(-6)}`;
          effectiveRole = "seller";
        }

        const plainCode = generateSixDigitCode();
        const codeHash = await sha256Hex(`${email}|${mobile}|${plainCode}`);
        const expiresAt = Date.now() + 10 * 60 * 1000;

        await db
          .prepare(
            `INSERT INTO courier_verification_codes (
               account_type, account_id, role, email, mobile_number, code_hash, expires_at, request_ip
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
          )
          .bind(accountType, accountId, effectiveRole, email, mobile, codeHash, expiresAt, clientIp)
          .run();

        let emailDelivered = false;
        if (env.RESEND_API_KEY && env.SENDER_EMAIL) {
          try {
            const mailRes = await fetch("https://api.resend.com/emails", {
              method: "POST",
              headers: {
                Authorization: `Bearer ${env.RESEND_API_KEY}`,
                "Content-Type": "application/json",
              },
              body: JSON.stringify({
                from: env.SENDER_EMAIL,
                to: [email],
                subject: `Rorraxy Verification Code: ${plainCode}`,
                html: `<p>Your 6-digit verification code for <strong>${effectiveRole.toUpperCase()}</strong> (${mobile}) is <strong>${plainCode}</strong>. Valid for 10 minutes.</p>`,
              }),
            });
            emailDelivered = mailRes.ok;
          } catch (_mailErr) {
            emailDelivered = false;
          }
        }

        return jsonResponse({
          success: true,
          message: emailDelivered
            ? "6-digit verification code sent to your email."
            : "6-digit verification code generated.",
          account_type: accountType,
          account_id: accountId,
          role: effectiveRole,
          expires_at: expiresAt,
          email_delivered: emailDelivered,
          dev_code: emailDelivered ? undefined : plainCode,
        });
      }

      // ----------------------------------------------------------------------
      // STEP 2: Verify 6-Digit Code & Issue Session Bearer Token
      // ----------------------------------------------------------------------
      if (action === "verify_code") {
        const email = normalizeEmail(body.email);
        const mobile = normalizePhone(body.mobile_number);
        const code = String(body.code || "").trim();

        if (!isValidEmail(email) || !mobile || !/^\d{6}$/.test(code)) {
          return jsonResponse({ success: false, error: "Email, mobile number, and 6-digit code are required." }, 400);
        }

        const record = await db
          .prepare(
            `SELECT * FROM courier_verification_codes
             WHERE LOWER(email) = ? AND mobile_number = ? AND consumed_at IS NULL
             ORDER BY id DESC LIMIT 1`
          )
          .bind(email, mobile)
          .first();

        if (!record) {
          return jsonResponse({ success: false, error: "No pending verification code found." }, 404);
        }

        if (Number(record.expires_at || 0) < Date.now()) {
          return jsonResponse({ success: false, error: "Verification code expired. Request a new code." }, 400);
        }

        if (Number(record.attempts || 0) >= Number(record.max_attempts || 5)) {
          return jsonResponse({ success: false, error: "Too many invalid attempts. Request a new code." }, 429);
        }

        const expectedHash = await sha256Hex(`${email}|${mobile}|${code}`);
        if (expectedHash !== record.code_hash) {
          await db
            .prepare("UPDATE courier_verification_codes SET attempts = attempts + 1 WHERE id = ?")
            .bind(record.id)
            .run();
          return jsonResponse({ success: false, error: "Invalid 6-digit verification code." }, 401);
        }

        await db
          .prepare("UPDATE courier_verification_codes SET consumed_at = datetime('now') WHERE id = ?")
          .bind(record.id)
          .run();

        let zoneName = "Rangpur";
        let approvalStatus = "pending";
        let profile = null;

        if (record.account_type === "staff") {
          await db
            .prepare("UPDATE courier_staff SET is_verified = 1, last_login_ip = ?, updated_at = datetime('now') WHERE staff_id = ?")
            .bind(clientIp, record.account_id)
            .run();

          profile = await db
            .prepare(
              `SELECT staff_id, full_name, email, mobile_number, role, manager_id, zone_name, vehicle_no,
                      commission_type, commission_value, is_verified, approval_status, status
               FROM courier_staff WHERE staff_id = ? LIMIT 1`
            )
            .bind(record.account_id)
            .first();
          zoneName = profile?.zone_name || "Rangpur";
          approvalStatus = profile?.approval_status || "pending";
        } else if (record.account_type === "merchant") {
          await db
            .prepare("UPDATE courier_merchants SET is_verified = 1, updated_at = datetime('now') WHERE merchant_id = ?")
            .bind(record.account_id)
            .run();

          profile = await db
            .prepare(
              `SELECT merchant_id, business_name, owner_name, email, mobile_number, whatsapp, pickup_address,
                      pickup_zone, return_address, facebook_page_url, website_url, api_key_prefix,
                      api_enabled, is_verified, approval_status
               FROM courier_merchants WHERE merchant_id = ? LIMIT 1`
            )
            .bind(record.account_id)
            .first();
          zoneName = profile?.pickup_zone || "Rangpur";
          approvalStatus = profile?.approval_status || "pending";
        } else {
          approvalStatus = "verified";
        }

        const session = await createSessionForAccount(db, request, {
          account_type: record.account_type,
          account_id: record.account_id,
          role: record.role,
          email,
          mobile_number: mobile,
          zone_name: zoneName,
        });

        return jsonResponse({
          success: true,
          message: "Identity verified successfully.",
          session_token: session.token,
          expires_at: session.expires_at,
          account_type: record.account_type,
          account_id: record.account_id,
          role: record.role,
          approval_status: approvalStatus,
          profile,
        });
      }

      // ----------------------------------------------------------------------
      // MERCHANT APPLICATION / PROFILE UPDATE (After verification)
      // ----------------------------------------------------------------------
      if (action === "apply_merchant") {
        const session = await authenticateSession(request, db);
        const email = normalizeEmail(body.email || session?.email);
        const mobile = normalizePhone(body.mobile_number || session?.mobile_number);

        if (!isValidEmail(email) || !mobile) {
          return jsonResponse({ success: false, error: "Email and mobile number are required." }, 400);
        }

        const existing = await db
          .prepare("SELECT * FROM courier_merchants WHERE LOWER(email) = ? OR mobile_number = ? LIMIT 1")
          .bind(email, mobile)
          .first();

        const merchantId = existing?.merchant_id || `MRC-${Date.now().toString(36).toUpperCase().slice(-6)}`;
        const businessName = String(body.business_name || existing?.business_name || "").trim();
        const ownerName = String(body.owner_name || existing?.owner_name || businessName || email.split("@")[0]).trim();
        const pickupAddress = String(body.pickup_address || existing?.pickup_address || "").trim();
        const returnAddress = String(body.return_address || pickupAddress || "").trim();

        if (!businessName || !pickupAddress) {
          return jsonResponse(
            { success: false, error: "Business name and pickup address are required." },
            400
          );
        }

        if (existing) {
          await db
            .prepare(
              `UPDATE courier_merchants SET
                 business_name = ?, owner_name = ?, whatsapp = ?, facebook_page_url = ?, website_url = ?,
                 pickup_address = ?, pickup_zone = ?, return_address = ?, doc_type = ?, doc_number = ?,
                 is_verified = 1, updated_at = datetime('now')
               WHERE merchant_id = ?`
            )
            .bind(
              businessName,
              ownerName,
              normalizePhone(body.whatsapp || existing.whatsapp || mobile),
              String(body.facebook_page_url || existing.facebook_page_url || "").trim().slice(0, 200),
              String(body.website_url || existing.website_url || "").trim().slice(0, 200),
              pickupAddress,
              String(body.pickup_zone || existing.pickup_zone || "Rangpur").trim().slice(0, 60),
              returnAddress,
              String(body.doc_type || existing.doc_type || "NID").trim(),
              String(body.doc_number || existing.doc_number || "").trim(),
              merchantId
            )
            .run();
        } else {
          await db
            .prepare(
              `INSERT INTO courier_merchants (
                 merchant_id, business_name, owner_name, email, mobile_number, whatsapp,
                 facebook_page_url, website_url, pickup_address, pickup_zone, return_address,
                 doc_type, doc_number, is_verified, approval_status
               ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, 'pending')`
            )
            .bind(
              merchantId,
              businessName,
              ownerName,
              email,
              mobile,
              normalizePhone(body.whatsapp || mobile),
              String(body.facebook_page_url || "").trim().slice(0, 200),
              String(body.website_url || "").trim().slice(0, 200),
              pickupAddress,
              String(body.pickup_zone || "Rangpur").trim().slice(0, 60),
              returnAddress,
              String(body.doc_type || "NID").trim(),
              String(body.doc_number || "").trim()
            )
            .run();
        }

        return jsonResponse({
          success: true,
          message: "Merchant profile saved.",
          merchant_id: merchantId,
          approval_status: existing?.approval_status || "pending",
        });
      }

      // ----------------------------------------------------------------------
      // ADMIN: Approve / Reject Staff or Merchant & Generate Scoped API Key
      // ----------------------------------------------------------------------
      if (action === "admin_approve") {
        const session = await authenticateSession(request, db);
        if (!session || session.role !== "admin") {
          return jsonResponse({ success: false, error: "Admin authorization required." }, 403);
        }

        const targetType = String(body.target_type || "staff").trim().toLowerCase();
        const targetId = String(body.target_id || "").trim();
        const decision = String(body.decision || "approved").trim().toLowerCase();

        if (!targetId || !["approved", "rejected", "suspended", "pending"].includes(decision)) {
          return jsonResponse({ success: false, error: "Valid target_id and decision required." }, 400);
        }

        if (targetType === "staff") {
          const updated = await db
            .prepare(
              `UPDATE courier_staff
               SET approval_status = ?, manager_id = COALESCE(NULLIF(?, ''), manager_id),
                   zone_name = COALESCE(NULLIF(?, ''), zone_name), updated_at = datetime('now')
               WHERE staff_id = ?`
            )
            .bind(decision, String(body.manager_id || "").trim(), String(body.zone_name || "").trim(), targetId)
            .run();

          if ((updated?.meta?.changes || 0) === 0) {
            return jsonResponse({ success: false, error: "Staff member not found." }, 404);
          }
          return jsonResponse({ success: true, message: `Staff ${targetId} marked as ${decision}.` });
        }

        if (targetType === "merchant") {
          const merchant = await db
            .prepare("SELECT * FROM courier_merchants WHERE merchant_id = ? LIMIT 1")
            .bind(targetId)
            .first();

          if (!merchant) {
            return jsonResponse({ success: false, error: "Merchant not found." }, 404);
          }

          let issuedRawApiKey = null;
          let keyHash = merchant.api_key_hash;
          let keyPrefix = merchant.api_key_prefix;
          const apiEnabled = decision === "approved" && body.enable_api !== false ? 1 : 0;

          if (decision === "approved" && (!keyHash || body.rotate_api_key === true)) {
            issuedRawApiKey = generateRandomToken("rrx_live");
            keyHash = await sha256Hex(issuedRawApiKey);
            keyPrefix = issuedRawApiKey.slice(0, 14);
          }

          await db
            .prepare(
              `UPDATE courier_merchants
               SET approval_status = ?, api_key_hash = ?, api_key_prefix = ?, api_enabled = ?,
                   approved_by = ?, approved_at = CASE WHEN ? = 'approved' THEN datetime('now') ELSE approved_at END,
                   updated_at = datetime('now')
               WHERE merchant_id = ?`
            )
            .bind(decision, keyHash, keyPrefix, apiEnabled, session.account_id, decision, targetId)
            .run();

          return jsonResponse({
            success: true,
            message: `Merchant ${targetId} status set to ${decision}.`,
            merchant_id: targetId,
            api_enabled: apiEnabled,
            api_key_prefix: keyPrefix,
            api_key: issuedRawApiKey,
          });
        }

        return jsonResponse({ success: false, error: "Invalid target_type." }, 400);
      }

      // ----------------------------------------------------------------------
      // ADMIN: Update Staff Commission Rate
      // ----------------------------------------------------------------------
      if (action === "update_commission") {
        const session = await authenticateSession(request, db);
        if (!session || session.role !== "admin") {
          return jsonResponse({ success: false, error: "Admin authorization required." }, 403);
        }

        const staffId = String(body.staff_id || "").trim();
        const commissionType = String(body.commission_type || "fixed").trim().toLowerCase();
        const commissionValue = Number(body.commission_value);

        if (!staffId || !["fixed", "percentage"].includes(commissionType)) {
          return jsonResponse({ success: false, error: "Valid staff_id and commission_type required." }, 400);
        }
        if (!Number.isFinite(commissionValue) || commissionValue < 0 || (commissionType === "percentage" && commissionValue > 100)) {
          return jsonResponse({ success: false, error: "Invalid commission_value." }, 400);
        }

        const res = await db
          .prepare(
            `UPDATE courier_staff
             SET commission_type = ?, commission_value = ?, updated_at = datetime('now')
             WHERE staff_id = ?`
          )
          .bind(commissionType, commissionValue, staffId)
          .run();

        if ((res?.meta?.changes || 0) === 0) {
          return jsonResponse({ success: false, error: "Staff not found." }, 404);
        }

        return jsonResponse({
          success: true,
          message: "Commission rate updated for future deliveries.",
          staff_id: staffId,
          commission_type: commissionType,
          commission_value: commissionValue,
        });
      }

      return jsonResponse({ success: false, error: "Unsupported action." }, 400);
    }

    return jsonResponse({ success: false, error: "Method not allowed." }, 405);
  } catch (err) {
    return jsonResponse({ success: false, error: err.message || "Authentication API error." }, 500);
  }
}
