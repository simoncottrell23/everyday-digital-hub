import {
  requirePlatformAdmin,
  json
} from "../../_lib/auth.js";

const HUB_ORIGIN =
  "https://hub.everydaydigitalsupport.co.uk";

function toHex(bytes) {
  return Array.from(bytes)
    .map(byte => byte.toString(16).padStart(2, "0"))
    .join("");
}

async function hashToken(token) {
  const bytes = new TextEncoder().encode(token);

  const digest = await crypto.subtle.digest(
    "SHA-256",
    bytes
  );

  return toHex(new Uint8Array(digest));
}

export async function onRequestPost(context) {

  const request = context.request;

  // Check request origin.
  if (request.headers.get("Origin") !== HUB_ORIGIN) {
    return json({
      success: false,
      message: "Invalid request origin"
    }, 403);
  }

  // Verify administrator permissions.
  const auth = await requirePlatformAdmin(context);

  if (auth.error) {
    return auth.error;
  }

  // Require JSON.
  const contentType =
    request.headers.get("Content-Type") || "";

  if (!/^application\/json(?:\s*;|$)/i.test(contentType)) {
    return json({
      success: false,
      message: "JSON required"
    }, 415);
  }

  let body;

  try {
    const text = await request.text();

    if (text.length > 1024) {
      return json({
        success: false,
        message: "Request too large"
      }, 413);
    }

    body = JSON.parse(text);

  } catch {
    return json({
      success: false,
      message: "Invalid JSON"
    }, 400);
  }

  const businessId = body?.business_id;

  if (
    !Number.isSafeInteger(businessId) ||
    businessId <= 0
  ) {
    return json({
      success: false,
      message: "Invalid business ID"
    }, 400);
  }

  try {

    const db = context.env.DB;

    // Verify business and active VisitFlow subscription.
    const business = await db.prepare(`
      SELECT
        b.id,
        b.business_name
      FROM businesses b
      JOIN subscriptions s
        ON s.business_id = b.id
      JOIN products p
        ON p.id = s.product_id
      WHERE b.id = ?
        AND b.status = 'active'
        AND s.status = 'active'
        AND p.product_name = 'VisitFlow'
      LIMIT 1
    `)
      .bind(businessId)
      .first();

    if (!business) {
      return json({
        success: false,
        message:
          "Active business with VisitFlow subscription required"
      }, 403);
    }

    // Generate a 32-byte random token.
    const randomBytes = new Uint8Array(32);
    crypto.getRandomValues(randomBytes);

    const token = toHex(randomBytes);
    const tokenHash = await hashToken(token);

    // UNIQUE business_id prevents duplicate token records.
    // INSERT, rather than REPLACE, avoids accidental rotation.
    const result = await db.prepare(`
      INSERT INTO visitflow_qr_tokens (
        business_id,
        token_hash,
        status
      )
      VALUES (?, ?, 'active')
      ON CONFLICT(business_id) DO NOTHING
    `)
      .bind(businessId, tokenHash)
      .run();

    if (result.meta.changes !== 1) {
      return json({
        success: false,
        message:
          "A QR token already exists for this business"
      }, 409);
    }

    return json({
      success: true,
      message: "VisitFlow QR token created",
      business_id: businessId,
      business_name: business.business_name,
      token,
      checkin_url:
        `${HUB_ORIGIN}/visitflow-checkin.html?token=${token}`
    });

  } catch (error) {

    console.error(
      "VisitFlow QR token creation failed:",
      error
    );

    return json({
      success: false,
      message: "Unable to create QR token"
    }, 500);

  }
}
