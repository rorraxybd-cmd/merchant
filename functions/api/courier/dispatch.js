/**
 * RORRAXY COURIER DISPATCH, LOCK & PARCEL MESSAGE API
 * Endpoint: /api/courier/dispatch
 *
 * Supports:
 *  1. Creating shipment & generating unique QR/tracking code (`tracking_code`) from:
 *     - Seller orders (`retail_orders` / `wholesale_orders`)
 *     - Merchant Portal (authenticated session)
 *     - External Merchant Website (scoped `X-API-Key` + rate limit + idempotency)
 *  2. Locking (`is_locked = 1`) and dispatching parcel toward Manager so original
 *     parcel data cannot be tampered with mid-transit.
 *  3. Seller <-> Manager parcel-linked chat & Manager QR-linked urgent alerts for Riders.
 *  4. Reading shipments & notifications for Seller, Merchant, Manager, Rider, Driver, Admin.
 */

import { authenticateSession, authenticateMerchantApiKey, sha256Hex } from "./auth.js";

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PUT, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-API-Key, X-Session-Token",
};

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

function normalizePhone(phone) {
  return String(phone || "").replace(/[^0-9+]/g, "").trim();
}

function generateTrackingCode() {
  const now = new Date();
  const ym = `${String(now.getUTCFullYear()).slice(-2)}${String(now.getUTCMonth() + 1).padStart(2, "0")}`;
  const bytes = new Uint8Array(4);
  crypto.getRandomValues(bytes);
  const num = Array.from(bytes)
    .map((b) => b.toString(10))
    .join("")
    .slice(0, 6)
    .padStart(6, "0");
  return `RRX-${ym}-${num}`;
}

/**
 * Determines route type:
 * - Same zone (e.g., Rangpur -> Rangpur) => 'local' (streamlined local flow)
 * - Different zones (e.g., Dhaka -> Rangpur) => 'inter_zone' (manager/driver/hub chain)
 */
function resolveRouteType(pickupZone, deliveryZone, explicitRoute) {
  const reqRoute = String(explicitRoute || "").trim().toLowerCase();
  if (reqRoute === "local" || reqRoute === "inter_zone") {
    return reqRoute;
  }
  const p = String(pickupZone || "").trim().toLowerCase();
  const d = String(deliveryZone || "").trim().toLowerCase();
  return p && d && p === d ? "local" : "inter_zone";
}

async function addNotification(db, params) {
  await db
    .prepare(
      `INSERT INTO courier_notifications (user_id, user_role, tracking_code, title, body, notif_type)
       VALUES (?, ?, ?, ?, ?, ?)`
    )
    .bind(
      params.user_id,
      params.user_role,
      params.tracking_code || null,
      params.title,
      params.body,
      params.notif_type || "status"
    )
    .run();
}

async function findZoneManagerId(db, zoneName) {
  const mgr = await db
    .prepare(
      `SELECT staff_id FROM courier_staff
       WHERE role = 'manager' AND approval_status = 'approved' AND status = 'active'
         AND LOWER(zone_name) = LOWER(?)
       ORDER BY id ASC LIMIT 1`
    )
    .bind(zoneName)
    .first();
  if (mgr?.staff_id) return mgr.staff_id;

  const fallbackMgr = await db
    .prepare(
      `SELECT staff_id FROM courier_staff
       WHERE role = 'manager' AND approval_status = 'approved' AND status = 'active'
       ORDER BY id ASC LIMIT 1`
    )
    .first();
  return fallbackMgr?.staff_id || null;
}

export async function onRequest(context) {
  const { request, env } = context;

  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  const db = getDB(env);
  if (!db) {
    return jsonResponse({ success: false, error: "D1 database binding missing." }, 500);
  }

  const url = new URL(request.url);

  try {
    // ------------------------------------------------------------------------
    // GET: Shipments List, Single Tracking Lookup, Messages & Notifications
    // ------------------------------------------------------------------------
    if (request.method === "GET") {
      const action = (url.searchParams.get("action") || "list").trim();
      const trackingCode = (url.searchParams.get("tracking_code") || "").trim().toUpperCase();
      const session = await authenticateSession(request, db);

      // Public/Seller/Staff single tracking lookup by exact tracking_code
      if (trackingCode && action === "track") {
        const shipment = await db
          .prepare(
            `SELECT tracking_code, order_source, route_type, customer_name, customer_phone,
                    shipping_address, pickup_zone, delivery_zone, items_summary, cod_amount,
                    is_locked, locked_at, current_status, current_holder_id, current_holder_name,
                    current_holder_role, assigned_manager_id, assigned_rider_id, is_urgent,
                    urgent_note, delivered_at, returned_at, created_at, updated_at
             FROM courier_shipments WHERE tracking_code = ? LIMIT 1`
          )
          .bind(trackingCode)
          .first();

        if (!shipment) {
          return jsonResponse({ success: false, error: "Tracking code not found." }, 404);
        }

        const logs = await db
          .prepare(
            `SELECT action_type, from_status, to_status, from_holder_name, to_holder_name,
                    to_holder_role, zone_name, note, created_at
             FROM courier_logs WHERE tracking_code = ? ORDER BY id ASC`
          )
          .bind(trackingCode)
          .all();

        const messages = await db
          .prepare(
            `SELECT id, tracking_code, sender_id, sender_name, sender_role, recipient_role,
                    message_text, is_urgent_alert, created_at
             FROM courier_messages WHERE tracking_code = ? ORDER BY id ASC`
          )
          .bind(trackingCode)
          .all();

        return jsonResponse({
          success: true,
          shipment,
          logs: logs.results || [],
          messages: messages.results || [],
        });
      }

      if (!session) {
        return jsonResponse({ success: false, error: "Authentication required." }, 401);
      }

      if (action === "notifications") {
        const notifs = await db
          .prepare(
            `SELECT id, tracking_code, title, body, notif_type, is_read, created_at
             FROM courier_notifications
             WHERE user_id = ?
             ORDER BY id DESC LIMIT 60`
          )
          .bind(session.account_id)
          .all();

        return jsonResponse({ success: true, notifications: notifs.results || [] });
      }

      if (action === "messages") {
        if (!trackingCode) {
          return jsonResponse({ success: false, error: "tracking_code is required." }, 400);
        }
        const msgs = await db
          .prepare(
            `SELECT id, tracking_code, sender_id, sender_name, sender_role, recipient_role,
                    message_text, is_urgent_alert, is_read, created_at
             FROM courier_messages WHERE tracking_code = ? ORDER BY id ASC`
          )
          .bind(trackingCode)
          .all();
        return jsonResponse({ success: true, messages: msgs.results || [] });
      }

      // Role-scoped shipment list
      let sql = "SELECT * FROM courier_shipments WHERE 1=1";
      const binds = [];

      if (session.role === "seller" || session.account_type === "merchant") {
        sql += " AND seller_id = ?";
        binds.push(session.account_id);
      } else if (session.role === "manager") {
        sql += " AND (assigned_manager_id = ? OR current_holder_id = ? OR LOWER(delivery_zone) = LOWER(?) OR LOWER(pickup_zone) = LOWER(?))";
        binds.push(session.account_id, session.account_id, session.zone_name || "", session.zone_name || "");
      } else if (session.role === "rider") {
        sql += " AND (assigned_rider_id = ? OR current_holder_id = ?)";
        binds.push(session.account_id, session.account_id);
      } else if (session.role === "driver") {
        sql += " AND current_holder_id = ?";
        binds.push(session.account_id);
      }

      const statusFilter = (url.searchParams.get("status") || "").trim();
      if (statusFilter) {
        sql += " AND current_status = ?";
        binds.push(statusFilter);
      }

      sql += " ORDER BY id DESC LIMIT 200";
      const rows = await db.prepare(sql).bind(...binds).all();
      return jsonResponse({ success: true, shipments: rows.results || [] });
    }

    // ------------------------------------------------------------------------
    // POST / PUT: Create Shipment & Code, Lock/Dispatch, or Send Parcel Message
    // ------------------------------------------------------------------------
    if (request.method === "POST" || request.method === "PUT") {
      const body = await request.json().catch(() => null);
      if (!body || typeof body !== "object") {
        return jsonResponse({ success: false, error: "Invalid JSON payload." }, 400);
      }

      const action = String(body.action || "create_shipment").trim();

      // ----------------------------------------------------------------------
      // A. EXTERNAL MERCHANT WEBSITE API (X-API-Key protected)
      // ----------------------------------------------------------------------
      if (action === "api_create_shipment") {
        const apiAuth = await authenticateMerchantApiKey(request, db);
        if (!apiAuth) {
          return jsonResponse({ success: false, error: "Missing or invalid X-API-Key." }, 401);
        }
        if (apiAuth.blocked) {
          return jsonResponse({ success: false, error: apiAuth.reason }, 429);
        }

        const merchant = apiAuth.merchant;
        const customerName = String(body.customer_name || "").trim();
        const customerPhone = normalizePhone(body.customer_phone);
        const shippingAddress = String(body.shipping_address || "").trim();
        const codAmount = Number(body.cod_amount ?? 0);

        if (!customerName || customerPhone.replace(/[^0-9]/g, "").length < 6 || !shippingAddress) {
          return jsonResponse(
            { success: false, error: "customer_name, customer_phone, and shipping_address are required." },
            400
          );
        }
        if (!Number.isFinite(codAmount) || codAmount < 0) {
          return jsonResponse({ success: false, error: "cod_amount must be a non-negative number." }, 400);
        }

        const externalOrderId = String(body.external_order_id || "").trim() || null;
        const idempotencyKey =
          String(body.idempotency_key || "").trim() ||
          (externalOrderId ? `${merchant.merchant_id}:${externalOrderId}` : null);

        if (idempotencyKey) {
          const existing = await db
            .prepare("SELECT tracking_code, current_status, is_locked, route_type FROM courier_shipments WHERE idempotency_key = ? LIMIT 1")
            .bind(idempotencyKey)
            .first();
          if (existing) {
            return jsonResponse({
              success: true,
              duplicate: true,
              tracking_code: existing.tracking_code,
              current_status: existing.current_status,
              is_locked: existing.is_locked,
              route_type: existing.route_type,
            });
          }
        }

        const pickupZone = String(body.pickup_zone || merchant.pickup_zone || "Rangpur").trim();
        const deliveryZone = String(body.delivery_zone || pickupZone).trim();
        const routeType = resolveRouteType(pickupZone, deliveryZone, body.route_type);
        const assignedManagerId = await findZoneManagerId(db, deliveryZone);
        const autoLock = body.auto_lock === true ? 1 : 0;

        let trackingCode = generateTrackingCode();
        for (let i = 0; i < 5; i++) {
          const dup = await db.prepare("SELECT id FROM courier_shipments WHERE tracking_code = ? LIMIT 1").bind(trackingCode).first();
          if (!dup) break;
          trackingCode = generateTrackingCode();
        }

        const initialStatus = autoLock ? "locked_dispatched" : "draft";
        const ins = await db
          .prepare(
            `INSERT INTO courier_shipments (
               tracking_code, idempotency_key, order_source, external_order_id, seller_id,
               seller_name, seller_phone, customer_name, customer_phone, shipping_address,
               pickup_zone, delivery_zone, route_type, items_summary, parcel_weight_kg,
               cod_amount, delivery_charge, is_locked, locked_at, current_status,
               current_holder_id, current_holder_name, current_holder_role, assigned_manager_id
             ) VALUES (?, ?, 'merchant_api', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'seller', ?)`
          )
          .bind(
            trackingCode,
            idempotencyKey,
            externalOrderId,
            merchant.merchant_id,
            merchant.business_name,
            merchant.mobile_number,
            customerName,
            customerPhone,
            shippingAddress,
            pickupZone,
            deliveryZone,
            routeType,
            String(body.items_summary || "Merchant API Parcel").trim().slice(0, 300),
            Number(body.parcel_weight_kg || 0.5),
            codAmount,
            Number(body.delivery_charge || 0),
            autoLock,
            autoLock ? new Date().toISOString() : null,
            initialStatus,
            merchant.merchant_id,
            merchant.business_name,
            assignedManagerId
          )
          .run();

        const shipmentId = ins.meta?.last_row_id;
        await db
          .prepare(
            `INSERT INTO courier_logs (
               shipment_id, tracking_code, action_type, from_status, to_status,
               from_holder_id, from_holder_name, to_holder_id, to_holder_name, to_holder_role, zone_name, note
             ) VALUES (?, ?, ?, NULL, ?, NULL, NULL, ?, ?, 'seller', ?, ?)`
          )
          .bind(
            shipmentId,
            trackingCode,
            autoLock ? "seller_locked" : "code_created",
            initialStatus,
            merchant.merchant_id,
            merchant.business_name,
            pickupZone,
            autoLock ? "Created & locked via Merchant API" : "Tracking code generated via Merchant API"
          )
          .run();

        if (assignedManagerId && autoLock) {
          await addNotification(db, {
            user_id: assignedManagerId,
            user_role: "manager",
            tracking_code: trackingCode,
            title: "New Locked Parcel Incoming",
            body: `${trackingCode} (${routeType.toUpperCase()}) dispatched by ${merchant.business_name}.`,
            notif_type: "dispatch",
          });
        }

        return jsonResponse({
          success: true,
          tracking_code: trackingCode,
          route_type: routeType,
          is_locked: autoLock,
          current_status: initialStatus,
        });
      }

      // ----------------------------------------------------------------------
      // B. AUTHENTICATED USER ACTIONS (Seller / Merchant / Manager / Admin)
      // ----------------------------------------------------------------------
      const session = await authenticateSession(request, db);
      if (!session) {
        return jsonResponse({ success: false, error: "Authentication required." }, 401);
      }

      // Create shipment & generate QR/Tracking code from Seller or Merchant Portal
      if (action === "create_shipment") {
        if (!["seller", "merchant", "admin", "manager"].includes(session.role) && session.account_type !== "merchant") {
          return jsonResponse({ success: false, error: "Not authorized to create shipments." }, 403);
        }

        const customerName = String(body.customer_name || "").trim();
        const customerPhone = normalizePhone(body.customer_phone);
        const shippingAddress = String(body.shipping_address || "").trim();
        const codAmount = Number(body.cod_amount ?? 0);

        if (!customerName || customerPhone.replace(/[^0-9]/g, "").length < 6 || !shippingAddress) {
          return jsonResponse(
            { success: false, error: "Customer name, valid mobile number, and address are required." },
            400
          );
        }
        if (!Number.isFinite(codAmount) || codAmount < 0) {
          return jsonResponse({ success: false, error: "Valid COD amount is required." }, 400);
        }

        const sellerId = String(body.seller_id || session.account_id).trim();
        const pickupZone = String(body.pickup_zone || session.zone_name || "Rangpur").trim();
        const deliveryZone = String(body.delivery_zone || pickupZone).trim();
        const routeType = resolveRouteType(pickupZone, deliveryZone, body.route_type);
        const assignedManagerId = await findZoneManagerId(db, deliveryZone);
        const subOrderId = String(body.sub_order_id || "").trim() || null;

        let trackingCode = generateTrackingCode();
        for (let i = 0; i < 5; i++) {
          const dup = await db.prepare("SELECT id FROM courier_shipments WHERE tracking_code = ? LIMIT 1").bind(trackingCode).first();
          if (!dup) break;
          trackingCode = generateTrackingCode();
        }

        const holderRole = session.role === "manager" ? "manager" : "seller";
        const initialStatus = holderRole === "manager" ? "manager_received" : "draft";

        const ins = await db
          .prepare(
            `INSERT INTO courier_shipments (
               tracking_code, order_source, sub_order_id, seller_id, seller_name, seller_phone,
               customer_name, customer_phone, shipping_address, pickup_zone, delivery_zone,
               route_type, items_summary, parcel_weight_kg, cod_amount, delivery_charge,
               is_locked, current_status, current_holder_id, current_holder_name,
               current_holder_role, assigned_manager_id
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?)`
          )
          .bind(
            trackingCode,
            String(body.order_source || (session.account_type === "merchant" ? "merchant_portal" : "retail")).trim(),
            subOrderId,
            sellerId,
            String(body.seller_name || session.full_name || session.email || sellerId).trim(),
            normalizePhone(body.seller_phone || session.mobile_number || ""),
            customerName,
            customerPhone,
            shippingAddress,
            pickupZone,
            deliveryZone,
            routeType,
            String(body.items_summary || "").trim().slice(0, 300),
            Number(body.parcel_weight_kg || 0.5),
            codAmount,
            Number(body.delivery_charge || 0),
            initialStatus,
            session.account_id,
            session.full_name || session.email || session.account_id,
            holderRole,
            assignedManagerId
          )
          .run();

        const shipmentId = ins.meta?.last_row_id;
        await db
          .prepare(
            `INSERT INTO courier_logs (
               shipment_id, tracking_code, action_type, from_status, to_status,
               from_holder_id, from_holder_name, to_holder_id, to_holder_name, to_holder_role, zone_name, note
             ) VALUES (?, ?, 'code_created', NULL, ?, NULL, NULL, ?, ?, ?, ?, 'Tracking/QR code generated')`
          )
          .bind(
            shipmentId,
            trackingCode,
            initialStatus,
            session.account_id,
            session.full_name || session.email || session.account_id,
            holderRole,
            pickupZone
          )
          .run();

        return jsonResponse({
          success: true,
          message: "Tracking & QR code generated.",
          tracking_code: trackingCode,
          route_type: routeType,
          current_status: initialStatus,
        });
      }

      // Edit shipment ONLY while unlocked (`is_locked = 0`)
      if (action === "update_draft") {
        const code = String(body.tracking_code || "").trim().toUpperCase();
        const shipment = await db
          .prepare("SELECT * FROM courier_shipments WHERE tracking_code = ? LIMIT 1")
          .bind(code)
          .first();

        if (!shipment) {
          return jsonResponse({ success: false, error: "Shipment not found." }, 404);
        }
        if (Number(shipment.is_locked) === 1) {
          return jsonResponse({ success: false, error: "Shipment is locked and cannot be edited." }, 409);
        }
        if (session.role !== "admin" && shipment.seller_id !== session.account_id) {
          return jsonResponse({ success: false, error: "Forbidden." }, 403);
        }

        const nextCustomerName = String(body.customer_name || shipment.customer_name).trim();
        const nextCustomerPhone = normalizePhone(body.customer_phone || shipment.customer_phone);
        const nextAddress = String(body.shipping_address || shipment.shipping_address).trim();
        const nextCod = body.cod_amount !== undefined ? Number(body.cod_amount) : Number(shipment.cod_amount);
        const nextPickupZone = String(body.pickup_zone || shipment.pickup_zone).trim();
        const nextDeliveryZone = String(body.delivery_zone || shipment.delivery_zone).trim();
        const nextRoute = resolveRouteType(nextPickupZone, nextDeliveryZone, body.route_type);

        await db
          .prepare(
            `UPDATE courier_shipments
             SET customer_name = ?, customer_phone = ?, shipping_address = ?, cod_amount = ?,
                 pickup_zone = ?, delivery_zone = ?, route_type = ?, updated_at = datetime('now')
             WHERE tracking_code = ?`
          )
          .bind(nextCustomerName, nextCustomerPhone, nextAddress, nextCod, nextPickupZone, nextDeliveryZone, nextRoute, code)
          .run();

        return jsonResponse({ success: true, message: "Draft shipment updated.", tracking_code: code, route_type: nextRoute });
      }

      // Seller/Merchant Locks & Dispatches parcel to Manager
      if (action === "lock_dispatch") {
        const code = String(body.tracking_code || "").trim().toUpperCase();
        const shipment = await db
          .prepare("SELECT * FROM courier_shipments WHERE tracking_code = ? LIMIT 1")
          .bind(code)
          .first();

        if (!shipment) {
          return jsonResponse({ success: false, error: "Shipment not found." }, 404);
        }
        if (session.role !== "admin" && shipment.seller_id !== session.account_id) {
          return jsonResponse({ success: false, error: "Forbidden." }, 403);
        }
        if (Number(shipment.is_locked) === 1) {
          return jsonResponse({ success: true, already_locked: true, tracking_code: code, current_status: shipment.current_status });
        }

        const managerId = shipment.assigned_manager_id || (await findZoneManagerId(db, shipment.delivery_zone));

        await db
          .prepare(
            `UPDATE courier_shipments
             SET is_locked = 1, locked_at = datetime('now'), current_status = 'locked_dispatched',
                 assigned_manager_id = COALESCE(assigned_manager_id, ?), updated_at = datetime('now')
             WHERE tracking_code = ?`
          )
          .bind(managerId, code)
          .run();

        await db
          .prepare(
            `INSERT INTO courier_logs (
               shipment_id, tracking_code, action_type, from_status, to_status,
               from_holder_id, from_holder_name, to_holder_id, to_holder_name, to_holder_role, zone_name, note
             ) VALUES (?, ?, 'seller_locked', ?, 'locked_dispatched', ?, ?, ?, 'Zone Manager', 'manager', ?, 'Locked & dispatched to Manager')`
          )
          .bind(
            shipment.id,
            code,
            shipment.current_status,
            shipment.current_holder_id,
            shipment.current_holder_name,
            managerId || "PENDING_MANAGER",
            shipment.pickup_zone
          )
          .run();

        if (managerId) {
          await addNotification(db, {
            user_id: managerId,
            user_role: "manager",
            tracking_code: code,
            title: "Parcel Locked & Sent to Hub",
            body: `${code} (${shipment.route_type.toUpperCase()}) ready to receive from ${shipment.seller_name || shipment.seller_id}.`,
            notif_type: "dispatch",
          });
        }

        return jsonResponse({
          success: true,
          message: "Parcel locked and dispatched to Manager.",
          tracking_code: code,
          current_status: "locked_dispatched",
        });
      }

      // Send Parcel QR-Linked Chat Message or Manager Urgent Rider Alert
      if (action === "send_message") {
        const code = String(body.tracking_code || "").trim().toUpperCase();
        const messageText = String(body.message_text || "").trim().slice(0, 600);
        const isUrgentAlert = body.is_urgent_alert === true || Number(body.is_urgent_alert) === 1 ? 1 : 0;

        if (!code || !messageText) {
          return jsonResponse({ success: false, error: "tracking_code and message_text are required." }, 400);
        }

        const shipment = await db
          .prepare("SELECT * FROM courier_shipments WHERE tracking_code = ? LIMIT 1")
          .bind(code)
          .first();

        if (!shipment) {
          return jsonResponse({ success: false, error: "Shipment not found." }, 404);
        }

        // Seller chats with Manager; Manager can message Seller or send Urgent Alert to Rider
        let recipientRole = "manager";
        let recipientId = shipment.assigned_manager_id || null;

        if (session.role === "manager" || session.role === "admin") {
          if (isUrgentAlert && (shipment.assigned_rider_id || shipment.current_holder_role === "rider")) {
            recipientRole = "rider";
            recipientId = shipment.assigned_rider_id || shipment.current_holder_id;
          } else {
            recipientRole = "seller";
            recipientId = shipment.seller_id;
          }
        } else if (session.role !== "seller" && session.account_type !== "merchant") {
          return jsonResponse({ success: false, error: "Not permitted to post messages on this parcel." }, 403);
        }

        await db
          .prepare(
            `INSERT INTO courier_messages (
               tracking_code, sender_id, sender_name, sender_role, recipient_role, recipient_id, message_text, is_urgent_alert
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
          )
          .bind(
            code,
            session.account_id,
            session.full_name || session.email || session.account_id,
            session.role,
            recipientRole,
            recipientId,
            messageText,
            isUrgentAlert
          )
          .run();

        if (isUrgentAlert && (session.role === "manager" || session.role === "admin")) {
          await db
            .prepare(
              `UPDATE courier_shipments
               SET is_urgent = 1, urgent_note = ?, updated_at = datetime('now')
               WHERE tracking_code = ?`
            )
            .bind(messageText, code)
            .run();
        }

        if (recipientId) {
          await addNotification(db, {
            user_id: recipientId,
            user_role: recipientRole,
            tracking_code: code,
            title: isUrgentAlert ? `URGENT QR NOTE: ${code}` : `New Message on ${code}`,
            body: messageText,
            notif_type: isUrgentAlert ? "urgent" : "chat",
          });
        }

        return jsonResponse({
          success: true,
          message: "Message sent.",
          tracking_code: code,
          is_urgent_alert: isUrgentAlert,
        });
      }

      if (action === "mark_notifications_read") {
        await db
          .prepare("UPDATE courier_notifications SET is_read = 1 WHERE user_id = ?")
          .bind(session.account_id)
          .run();
        return jsonResponse({ success: true, message: "Notifications marked as read." });
      }

      return jsonResponse({ success: false, error: "Unsupported POST action." }, 400);
    }

    return jsonResponse({ success: false, error: "Method not allowed." }, 405);
  } catch (err) {
    return jsonResponse({ success: false, error: err.message || "Dispatch API error." }, 500);
  }
}
