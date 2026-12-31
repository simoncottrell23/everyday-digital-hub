import {
  requirePlatformAdmin,
  json
} from "../../_lib/auth.js";

export async function onRequestPost(context) {
  const request = context.request;

  // Only accept requests from our Hub.
  if (
    request.headers.get("Origin") !==
    "https://hub.everydaydigitalsupport.co.uk"
  ) {
    return json({
      success: false,
      message: "Invalid request origin"
    }, 403);
  }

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

  // Verify the administrator on the server.
  const auth = await requirePlatformAdmin(context);

  if (auth.error) {
    return auth.error;
  }

  // Limit request size.
  const length = Number(
    request.headers.get("Content-Length") || 0
  );

  if (length > 4096) {
    return json({
      success: false,
      message: "Request too large"
    }, 413);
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
      message: "Invalid business details"
    }, 400);
  }

  const businessId = body.id;

  const businessName =
    typeof body.business_name === "string"
      ? body.business_name.trim()
      : "";

  const contactEmail =
    typeof body.contact_email === "string"
      ? body.contact_email.trim().toLowerCase()
      : "";

  const phone =
    typeof body.phone === "string"
      ? body.phone.trim()
      : "";

  if (
    !Number.isSafeInteger(businessId) ||
    businessId <= 0
  ) {
    return json({
      success: false,
      message: "Invalid business ID"
    }, 400);
  }

  if (
    businessName.length < 2 ||
    businessName.length > 150
  ) {
    return json({
      success: false,
      message: "Enter a valid business name"
    }, 400);
  }

  if (
    contactEmail &&
    (
      contactEmail.length > 254 ||
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(
        contactEmail
      )
    )
  ) {
    return json({
      success: false,
      message: "Enter a valid contact email"
    }, 400);
  }

  if (phone.length > 30) {
    return json({
      success: false,
      message: "Telephone number is too long"
    }, 400);
  }

  try {
    const db = context.env.DB;

    // Check the business exists.
    const existing = await db.prepare(`
      SELECT id, business_name
      FROM businesses
      WHERE id = ?
    `)
      .bind(businessId)
      .first();

    if (!existing) {
      return json({
        success: false,
        message: "Business not found"
      }, 404);
    }

    // Check the new name isn't used elsewhere.
    const duplicate = await db.prepare(`
      SELECT id
      FROM businesses
      WHERE LOWER(TRIM(business_name)) = ?
        AND id != ?
    `)
      .bind(
        businessName.toLowerCase(),
        businessId
      )
      .first();

    if (duplicate) {
      return json({
        success: false,
        message: "Business name already registered"
      }, 409);
    }

    // Update the business and write an audit record
    // together in one D1 batch.
    await db.batch([
      db.prepare(`
        UPDATE businesses
        SET
          business_name = ?,
          contact_email = ?,
          phone = ?
        WHERE id = ?
      `).bind(
        businessName,
        contactEmail || null,
        phone || null,
        businessId
      ),

      db.prepare(`
        INSERT INTO audit_logs (
          actor_user_id,
          action,
          entity_type,
          entity_id,
          details
        )
        VALUES (?, ?, ?, ?, ?)
      `).bind(
        auth.admin.id,
        "business.updated",
        "business",
        businessId,
        JSON.stringify({
          previous_name: existing.business_name,
          new_name: businessName
        })
      )
    ]);

    return json({
      success: true,
      message: "Business updated successfully",
      business: {
        id: businessId,
        business_name: businessName,
        contact_email: contactEmail || null,
        phone: phone || null
      }
    });

  } catch (error) {
    console.error(
      "Business update failed:",
      error
    );

    return json({
      success: false,
      message: "Unable to update business"
    }, 500);
  }
}
