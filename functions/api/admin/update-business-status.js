import {
  requirePlatformAdmin,
  json
} from "../../_lib/auth.js";

const ALLOWED_STATUSES = [
  "active",
  "demo",
  "suspended"
];

export async function onRequestPost(context) {

  const request = context.request;

  // Check request origin.
  if (
    request.headers.get("Origin") !==
    "https://hub.everydaydigitalsupport.co.uk"
  ) {
    return json({
      success: false,
      message: "Invalid request origin"
    }, 403);
  }

  // Require JSON.
  const contentType =
    request.headers.get("Content-Type") || "";

  if (
    !contentType.toLowerCase().startsWith(
      "application/json"
    )
  ) {
    return json({
      success: false,
      message: "JSON required"
    }, 415);
  }

  // Verify administrator.
  const auth = await requirePlatformAdmin(context);

  if (auth.error) {
    return auth.error;
  }

  let body;

  try {
    body = await request.json();
  } catch {
    return json({
      success: false,
      message: "Invalid JSON"
    }, 400);
  }

  if (
    !body ||
    typeof body !== "object" ||
    Array.isArray(body)
  ) {
    return json({
      success: false,
      message: "Invalid request"
    }, 400);
  }

  const businessId = body.business_id;
  const newStatus = body.status;

  if (
    !Number.isSafeInteger(businessId) ||
    businessId <= 0
  ) {
    return json({
      success: false,
      message: "Invalid business ID"
    }, 400);
  }

  if (!ALLOWED_STATUSES.includes(newStatus)) {
    return json({
      success: false,
      message: "Invalid business status"
    }, 400);
  }

  // Protect our platform's own business account.
  if (businessId === 2) {
    return json({
      success: false,
      message:
        "Everyday Digital Support cannot be changed through this endpoint"
    }, 403);
  }

  try {

    const db = context.env.DB;

    const business = await db.prepare(`
      SELECT
        id,
        business_name,
        status
      FROM businesses
      WHERE id = ?
    `)
      .bind(businessId)
      .first();

    if (!business) {
      return json({
        success: false,
        message: "Business not found"
      }, 404);
    }

    if (business.status === newStatus) {
      return json({
        success: true,
        message: "Business already has this status",
        changed: false
      });
    }

    // Update status and record the change together.
    await db.batch([

      db.prepare(`
        UPDATE businesses
        SET status = ?
        WHERE id = ?
      `)
        .bind(newStatus, businessId),

      db.prepare(`
        INSERT INTO audit_logs (
          actor_user_id,
          action,
          entity_type,
          entity_id,
          details
        )
        VALUES (?, ?, ?, ?, ?)
      `)
        .bind(
          auth.admin.id,
          "business.status_changed",
          "business",
          businessId,
          JSON.stringify({
            previous_status: business.status,
            new_status: newStatus
          })
        )

    ]);

    return json({
      success: true,
      message: "Business status updated",
      changed: true,
      business: {
        id: businessId,
        business_name: business.business_name,
        previous_status: business.status,
        status: newStatus
      }
    });

  } catch (error) {

    console.error(
      "Business status update failed:",
      error
    );

    return json({
      success: false,
      message: "Unable to update business status"
    }, 500);

  }
}
