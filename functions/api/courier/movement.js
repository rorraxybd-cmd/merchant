/**
 * RORRAXY COURIER MOVEMENT, CUSTODY CHAIN & COMMISSION LOCK API
 * Endpoint: /api/courier/movement
 *
 * Core Custody Rule:
 *  - Whichever authenticated staff member (Manager, Driver/Truck, or Rider) scans/receives
 *    a parcel becomes its active custodian (`current_holder_id` & `current_holder_role`).
 *  - Local route (`local`) allows fast/direct flow; Inter-zone route (`inter_zone`) supports
 *    Manager -> Driver/Truck -> Destination Manager -> Rider -> Delivery (or reverse Return).
 *  - Commission is calculated & locked (`locked_commission_amount`) at delivery time from
 *    the delivering Rider's current rate in `courier_staff`, protecting historical payouts
 *    when Admin later adjusts commission rates.
 */

import { authenticateSession } from "./auth.js";

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PUT, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Session-Token",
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

/**
 * Calculates commission amount based on staff rate configuration.
 * - 'fixed': flat BDT/currency amount per delivered parcel
 * - 'percentage': percentage of COD amount (or delivery charge if COD is 0)
 */
function computeCommission(staffRow, codAmount, deliveryCharge) {
  const rate = Number(staffRow?.commission_value || 0);
  const cType = String(staffRow?.commission_type || "fixed").toLowerCase();
  if (!Number.isFinite(rate) || rate <= 0) {
    return { type: cType, rate: 0, amount: 0 };
  }
  if (cType === "percentage") {
    const base = Number(codAmount) > 0 ? Number(codAmount) : Number(deliveryCharge || 0);
    const amount = Number(((base * rate) / 100).toFixed(2));
    return { type: "percentage", rate, amount };
  }
  return { type: "fixed", rate, amount: Number(rate.toFixed(2)) };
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

  const session = await authenticateSession(request, db);
  if (!session) {
    return jsonResponse({ success: false, error: "Authentication required." }, 401);
  }

  const url = new URL(request.url);

  try {
    // ------------------------------------------------------------------------
    // GET: Role-Specific Sheets, Custody Inventory & Commission Settlement
    // ------------------------------------------------------------------------
    if (request.method === "GET") {
      const sheetType = (url.searchParams.get("sheet") || "custody").trim().toLowerCase();
      const dateFilter = (url.searchParams.get("date") || "").trim();
      const targetStaffId = (url.searchParams.get("staff_id") || "").trim();

      const effectiveActorId =
        session.role === "admin" && targetStaffId ? targetStaffId : session.account_id;

      // Parcels currently in actor's custody (`current_holder_id`)
      if (sheetType === "custody") {
        let sql = "SELECT * FROM courier_shipments WHERE current_holder_id = ?";
        const binds = [effectiveActorId];

        if (session.role === "manager" && !targetStaffId) {
          sql =
            "SELECT * FROM courier_shipments WHERE current_holder_id = ? OR assigned_manager_id = ?";
          binds.push(effectiveActorId);
        }

        sql += " ORDER BY is_urgent DESC, updated_at DESC LIMIT 200";
        const rows = await db.prepare(sql).bind(...binds).all();
        return jsonResponse({ success: true, sheet: "custody", shipments: rows.results || [] });
      }

      // Movement & handover history sheet for a specific staff member / date
      if (sheetType === "history") {
        let sql =
          "SELECT * FROM courier_logs WHERE (to_holder_id = ? OR from_holder_id = ?)";
        const binds = [effectiveActorId, effectiveActorId];

        if (dateFilter) {
          sql += " AND log_date = ?";
          binds.push(dateFilter);
        }

        sql += " ORDER BY id DESC LIMIT 250";
        const logs = await db.prepare(sql).bind(...binds).all();
        return jsonResponse({ success: true, sheet: "history", logs: logs.results || [] });
      }

      // Rider / Manager Commission & COD Summary
      if (sheetType === "settlement") {
        let sql = `
          SELECT tracking_code, customer_name, delivery_zone, cod_amount,
                 locked_commission_type, locked_commission_rate, locked_commission_amount,
                 cod_collected, cod_settled_to_manager, delivered_at
          FROM courier_shipments
          WHERE current_status = 'delivered'
        `;
        const binds = [];

        if (session.role === "rider") {
          sql += " AND delivered_by_rider_id = ?";
          binds.push(effectiveActorId);
        } else if (session.role === "manager") {
          sql += " AND assigned_manager_id = ?";
          binds.push(effectiveActorId);
        } else if (session.role !== "admin") {
          return jsonResponse({ success: false, error: "Forbidden." }, 403);
        }

        sql += " ORDER BY delivered_at DESC LIMIT 300";
        const rows = await db.prepare(sql).bind(...binds).all();
        const items = rows.results || [];

        const totalCommission = items.reduce((sum, r) => sum + Number(r.locked_commission_amount || 0), 0);
        const totalCodCollected = items.reduce((sum, r) => sum + Number(r.cod_amount || 0), 0);

        return jsonResponse({
          success: true,
          sheet: "settlement",
          delivered_count: items.length,
          total_commission: Number(totalCommission.toFixed(2)),
          total_cod_collected: Number(totalCodCollected.toFixed(2)),
          items,
        });
      }

      return jsonResponse({ success: false, error: "Unsupported sheet type." }, 400);
    }

    // ------------------------------------------------------------------------
    // POST: Receive, Handover (Driver/Rider), Deliver (Lock Commission), Return
    // ------------------------------------------------------------------------
    if (request.method === "POST" || request.method === "PUT") {
      const body = await request.json().catch(() => null);
      if (!body || typeof body !== "object") {
        return jsonResponse({ success: false, error: "Invalid JSON payload." }, 400);
      }

      const action = String(body.action || "").trim();
      const trackingCode = String(body.tracking_code || "").trim().toUpperCase();
      const note = String(body.note || "").trim().slice(0, 300);

      if (!trackingCode) {
        return jsonResponse({ success: false, error: "tracking_code is required." }, 400);
      }

      const shipment = await db
        .prepare("SELECT * FROM courier_shipments WHERE tracking_code = ? LIMIT 1")
        .bind(trackingCode)
        .first();

      if (!shipment) {
        return jsonResponse({ success: false, error: "Shipment not found." }, 404);
      }

      const actorId = session.account_id;
      const actorName = session.full_name || session.email || actorId;
      const actorRole = session.role;

      if (!["manager", "rider", "driver", "admin"].includes(actorRole)) {
        return jsonResponse({ success: false, error: "Staff role required for movement actions." }, 403);
      }

      // ----------------------------------------------------------------------
      // 1. RECEIVE PARCEL (Takes custody under whoever scans/receives)
      // ----------------------------------------------------------------------
      if (action === "receive") {
        if (Number(shipment.is_locked) !== 1 && actorRole !== "admin") {
          return jsonResponse({ success: false, error: "Seller has not locked & dispatched this parcel yet." }, 409);
        }

        let nextStatus = "manager_received";
        if (actorRole === "rider") {
          nextStatus = "with_rider";
        } else if (actorRole === "driver") {
          nextStatus = "with_driver";
        } else if (actorRole === "manager") {
          nextStatus =
            shipment.current_status === "with_driver" || shipment.route_type === "inter_zone"
              ? "dest_manager_received"
              : "manager_received";
        }

        const nextManagerId = actorRole === "manager" ? actorId : shipment.assigned_manager_id;
        const nextRiderId = actorRole === "rider" ? actorId : shipment.assigned_rider_id;

        await db
          .prepare(
            `UPDATE courier_shipments
             SET current_status = ?, current_holder_id = ?, current_holder_name = ?,
                 current_holder_role = ?, assigned_manager_id = COALESCE(?, assigned_manager_id),
                 assigned_rider_id = ?, updated_at = datetime('now')
             WHERE tracking_code = ?`
          )
          .bind(nextStatus, actorId, actorName, actorRole, nextManagerId, nextRiderId, trackingCode)
          .run();

        await db
          .prepare(
            `INSERT INTO courier_logs (
               shipment_id, tracking_code, action_type, from_status, to_status,
               from_holder_id, from_holder_name, to_holder_id, to_holder_name, to_holder_role, zone_name, note
             ) VALUES (?, ?, 'receive', ?, ?, ?, ?, ?, ?, ?, ?, ?)`
          )
          .bind(
            shipment.id,
            trackingCode,
            shipment.current_status,
            nextStatus,
            shipment.current_holder_id,
            shipment.current_holder_name,
            actorId,
            actorName,
            actorRole,
            session.zone_name || shipment.delivery_zone,
            note || `Received by ${actorRole} (${actorName})`
          )
          .run();

        await addNotification(db, {
          user_id: shipment.seller_id,
          user_role: "seller",
          tracking_code: trackingCode,
          title: `Parcel Received: ${trackingCode}`,
          body: `Now with ${actorRole.toUpperCase()} (${actorName}) — Status: ${nextStatus}.`,
          notif_type: "receive",
        });

        return jsonResponse({
          success: true,
          message: `Parcel ${trackingCode} received under ${actorName}.`,
          tracking_code: trackingCode,
          current_status: nextStatus,
          current_holder_id: actorId,
          current_holder_role: actorRole,
        });
      }

      // ----------------------------------------------------------------------
      // 2. ASSIGN / HANDOVER TO DRIVER OR RIDER
      // ----------------------------------------------------------------------
      if (action === "handover") {
        if (actorRole !== "manager" && actorRole !== "admin" && shipment.current_holder_id !== actorId) {
          return jsonResponse({ success: false, error: "Only current holder or Manager can handover this parcel." }, 403);
        }

        const targetStaffId = String(body.target_staff_id || "").trim();
        if (!targetStaffId) {
          return jsonResponse({ success: false, error: "target_staff_id is required for handover." }, 400);
        }

        const targetStaff = await db
          .prepare(
            `SELECT staff_id, full_name, role, zone_name, approval_status, status
             FROM courier_staff WHERE staff_id = ? LIMIT 1`
          )
          .bind(targetStaffId)
          .first();

        if (!targetStaff || targetStaff.status !== "active" || targetStaff.approval_status !== "approved") {
          return jsonResponse({ success: false, error: "Target staff is not active or approved." }, 404);
        }

        const nextStatus = targetStaff.role === "driver" ? "with_driver" : "with_rider";
        const nextRiderId = targetStaff.role === "rider" ? targetStaff.staff_id : shipment.assigned_rider_id;

        await db
          .prepare(
            `UPDATE courier_shipments
             SET current_status = ?, current_holder_id = ?, current_holder_name = ?,
                 current_holder_role = ?, assigned_rider_id = ?, updated_at = datetime('now')
             WHERE tracking_code = ?`
          )
          .bind(
            nextStatus,
            targetStaff.staff_id,
            targetStaff.full_name,
            targetStaff.role,
            nextRiderId,
            trackingCode
          )
          .run();

        await db
          .prepare(
            `INSERT INTO courier_logs (
               shipment_id, tracking_code, action_type, from_status, to_status,
               from_holder_id, from_holder_name, to_holder_id, to_holder_name, to_holder_role, zone_name, note
             ) VALUES (?, ?, 'handover', ?, ?, ?, ?, ?, ?, ?, ?, ?)`
          )
          .bind(
            shipment.id,
            trackingCode,
            shipment.current_status,
            nextStatus,
            actorId,
            actorName,
            targetStaff.staff_id,
            targetStaff.full_name,
            targetStaff.role,
            targetStaff.zone_name || shipment.delivery_zone,
            note || `Handed over to ${targetStaff.full_name} (${targetStaff.role})`
          )
          .run();

        await addNotification(db, {
          user_id: targetStaff.staff_id,
          user_role: targetStaff.role,
          tracking_code: trackingCode,
          title: `New Parcel Assigned: ${trackingCode}`,
          body: `${trackingCode} assigned to you. Scan/Receive to confirm custody.`,
          notif_type: "receive",
        });

        return jsonResponse({
          success: true,
          message: `Handed over to ${targetStaff.full_name}.`,
          tracking_code: trackingCode,
          current_status: nextStatus,
          current_holder_id: targetStaff.staff_id,
          current_holder_role: targetStaff.role,
        });
      }

      // ----------------------------------------------------------------------
      // 3. DELIVERED (Locks commission snapshot at delivery time)
      // ----------------------------------------------------------------------
      if (action === "mark_delivered") {
        if (actorRole !== "rider" && actorRole !== "admin") {
          return jsonResponse({ success: false, error: "Only a Rider can mark a parcel as delivered." }, 403);
        }
        if (shipment.current_status === "delivered") {
          return jsonResponse({ success: true, already_delivered: true, tracking_code: trackingCode });
        }
        if (actorRole === "rider" && shipment.current_holder_id !== actorId) {
          return jsonResponse({ success: false, error: "Parcel is not currently in your custody." }, 409);
        }

        const riderRow = await db
          .prepare("SELECT commission_type, commission_value FROM courier_staff WHERE staff_id = ? LIMIT 1")
          .bind(actorId)
          .first();

        const comm = computeCommission(riderRow, shipment.cod_amount, shipment.delivery_charge);
        const codCollected = Number(shipment.cod_amount || 0) > 0 ? 1 : 0;

        await db
          .prepare(
            `UPDATE courier_shipments
             SET current_status = 'delivered',
                 delivered_by_rider_id = ?,
                 locked_commission_type = ?,
                 locked_commission_rate = ?,
                 locked_commission_amount = ?,
                 cod_collected = ?,
                 delivered_at = datetime('now'),
                 updated_at = datetime('now')
             WHERE tracking_code = ?`
          )
          .bind(actorId, comm.type, comm.rate, comm.amount, codCollected, trackingCode)
          .run();

        await db
          .prepare(
            `INSERT INTO courier_logs (
               shipment_id, tracking_code, action_type, from_status, to_status,
               from_holder_id, from_holder_name, to_holder_id, to_holder_name, to_holder_role, zone_name, note
             ) VALUES (?, ?, 'delivered', ?, 'delivered', ?, ?, ?, ?, 'rider', ?, ?)`
          )
          .bind(
            shipment.id,
            trackingCode,
            shipment.current_status,
            actorId,
            actorName,
            actorId,
            actorName,
            shipment.delivery_zone,
            note || `Delivered by ${actorName}. Commission locked: ${comm.amount}`
          )
          .run();

        await addNotification(db, {
          user_id: shipment.seller_id,
          user_role: "seller",
          tracking_code: trackingCode,
          title: `Parcel Delivered: ${trackingCode}`,
          body: `Delivered to ${shipment.customer_name} by ${actorName}.`,
          notif_type: "delivered",
        });

        if (shipment.assigned_manager_id) {
          await addNotification(db, {
            user_id: shipment.assigned_manager_id,
            user_role: "manager",
            tracking_code: trackingCode,
            title: `Delivered: ${trackingCode}`,
            body: `COD ${shipment.cod_amount} | Rider commission locked: ${comm.amount}.`,
            notif_type: "delivered",
          });
        }

        return jsonResponse({
          success: true,
          message: "Parcel marked as delivered and commission locked.",
          tracking_code: trackingCode,
          locked_commission_amount: comm.amount,
        });
      }

      // ----------------------------------------------------------------------
      // 4. INITIATE / COMPLETE RETURN BACK TO SELLER
      // ----------------------------------------------------------------------
      if (action === "mark_return") {
        if (shipment.current_status === "delivered") {
          return jsonResponse({ success: false, error: "Delivered parcel cannot be marked as return." }, 409);
        }

        const completeToSeller = body.complete_to_seller === true && (actorRole === "manager" || actorRole === "admin");
        const nextStatus = completeToSeller
          ? "returned_to_seller"
          : actorRole === "manager"
          ? "return_with_manager"
          : "return_initiated";

        const nextHolderId = completeToSeller ? shipment.seller_id : actorId;
        const nextHolderName = completeToSeller ? shipment.seller_name || shipment.seller_id : actorName;
        const nextHolderRole = completeToSeller ? "seller" : actorRole;

        await db
          .prepare(
            `UPDATE courier_shipments
             SET current_status = ?, current_holder_id = ?, current_holder_name = ?,
                 current_holder_role = ?,
                 returned_at = CASE WHEN ? = 'returned_to_seller' THEN datetime('now') ELSE returned_at END,
                 updated_at = datetime('now')
             WHERE tracking_code = ?`
          )
          .bind(nextStatus, nextHolderId, nextHolderName, nextHolderRole, nextStatus, trackingCode)
          .run();

        await db
          .prepare(
            `INSERT INTO courier_logs (
               shipment_id, tracking_code, action_type, from_status, to_status,
               from_holder_id, from_holder_name, to_holder_id, to_holder_name, to_holder_role, zone_name, note
             ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
          )
          .bind(
            shipment.id,
            trackingCode,
            completeToSeller ? "returned_to_seller" : "return_initiated",
            shipment.current_status,
            nextStatus,
            actorId,
            actorName,
            nextHolderId,
            nextHolderName,
            nextHolderRole,
            shipment.delivery_zone,
            note || (completeToSeller ? "Returned back to seller" : `Return initiated by ${actorName}`)
          )
          .run();

        await addNotification(db, {
          user_id: shipment.seller_id,
          user_role: "seller",
          tracking_code: trackingCode,
          title: completeToSeller ? `Parcel Returned Back: ${trackingCode}` : `Return Initiated: ${trackingCode}`,
          body: note || `Status updated to ${nextStatus} by ${actorName}.`,
          notif_type: "return",
        });

        return jsonResponse({
          success: true,
          message: completeToSeller ? "Parcel returned to seller." : "Return status recorded.",
          tracking_code: trackingCode,
          current_status: nextStatus,
        });
      }

      return jsonResponse({ success: false, error: "Unsupported movement action." }, 400);
    }

    return jsonResponse({ success: false, error: "Method not allowed." }, 405);
  } catch (err) {
    return jsonResponse({ success: false, error: err.message || "Movement API error." }, 500);
  }
}
