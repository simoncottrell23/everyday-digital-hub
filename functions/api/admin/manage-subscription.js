import {
  requirePlatformAdmin,
  json
} from "../../_lib/auth.js";

const ALLOWED_ACTIONS = [
  "assign",
  "activate",
  "suspend"
];

const HUB_ORIGIN =
  "https://hub.everydaydigitalsupport.co.uk";

export async function onRequestPost(context) {

  const request = context.request;

  // =====================================
  // CHECK REQUEST ORIGIN
  // =====================================

  if (request.headers.get("Origin") !== HUB_ORIGIN) {
    return json({
      success: false,
      message: "Invalid request origin"
    }, 403);
  }

  // =====================================
  // REQUIRE JSON
  // =====================================

  const contentType =
    request.headers.get("Content-Type") || "";

  if (!/^application\/json(?:\s*;|$)/i.test(contentType)) {
    return json({
      success: false,
      message: "JSON required"
    }, 415);
  }

  // =====================================
  // VERIFY PLATFORM ADMINISTRATOR
  // =====================================

  const auth = await requirePlatformAdmin(context);

  if (auth.error) {
    return auth.error;
  }

  // =====================================
  // READ AND VALIDATE REQUEST
  // =====================================

  let body;

  try {
    const text = await request.text();

    if (text.length > 4096) {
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
  const productId = body.product_id;
  const action = body.action;

  if (
    !Number.isSafeInteger(businessId) ||
    businessId <= 0 ||
    !Number.isSafeInteger(productId) ||
    productId <= 0
  ) {
    return json({
      success: false,
      message: "Invalid business or product ID"
    }, 400);
  }

  if (!ALLOWED_ACTIONS.includes(action)) {
    return json({
      success: false,
      message: "Invalid subscription action"
    }, 400);
  }

  try {

    const db = context.env.DB;

    // =====================================
    // VERIFY BUSINESS
    // =====================================

    const business = await db.prepare(`
      SELECT id, business_name, status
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

    if (business.status === "suspended") {
      return json({
        success: false,
        message:
          "Cannot manage subscriptions for a suspended business"
      }, 403);
    }

    // =====================================
    // VERIFY PRODUCT
    // =====================================

    const product = await db.prepare(`
      SELECT id, product_name, status
      FROM products
      WHERE id = ?
    `)
      .bind(productId)
      .first();

    if (!product) {
      return json({
        success: false,
        message: "Product not found"
      }, 404);
    }

    if (product.status !== "available") {
      return json({
        success: false,
        message: "Product is not available"
      }, 403);
    }

    // =====================================
    // CHECK EXISTING SUBSCRIPTION
    // =====================================

    const existing = await db.prepare(`
      SELECT id, status
      FROM subscriptions
      WHERE business_id = ?
        AND product_id = ?
    `)
      .bind(businessId, productId)
      .first();

    // =====================================
    // ASSIGN NEW SUBSCRIPTION
    // =====================================

    if (action === "assign") {

      if (existing) {
        return json({
          success: false,
          message:
            "Subscription already exists. Use activate or suspend."
        }, 409);
      }

      await db.batch([

        db.prepare(`
          INSERT INTO subscriptions (
            business_id,
            product_id,
            status
          )
          VALUES (?, ?, 'active')
        `).bind(businessId, productId),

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
          "subscription.assigned",
          "business",
          businessId,
          JSON.stringify({
            product_id: productId,
            product_name: product.product_name,
            new_status: "active"
          })
        )

      ]);

      return json({
        success: true,
        message: "Product subscription assigned",
        business: business.business_name,
        product: product.product_name,
        status: "active"
      });
    }

    // =====================================
    // REQUIRE EXISTING SUBSCRIPTION
    // =====================================

    if (!existing) {
      return json({
        success: false,
        message: "Subscription not found"
      }, 404);
    }

    const newStatus =
      action === "activate"
        ? "active"
        : "suspended";

    if (existing.status === newStatus) {
      return json({
        success: true,
        changed: false,
        message: "Subscription already has this status"
      });
    }

    // =====================================
    // UPDATE SUBSCRIPTION + AUDIT LOG
    // =====================================

    await db.batch([

      db.prepare(`
        UPDATE subscriptions
        SET status = ?
        WHERE id = ?
      `).bind(
        newStatus,
        existing.id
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
        action === "activate"
          ? "subscription.activated"
          : "subscription.suspended",
        "subscription",
        existing.id,
        JSON.stringify({
          business_id: businessId,
          product_id: productId,
          product_name: product.product_name,
          previous_status: existing.status,
          new_status: newStatus
        })
      )

    ]);

    return json({
      success: true,
      changed: true,
      message: "Subscription updated successfully",
      business: business.business_name,
      product: product.product_name,
      previous_status: existing.status,
      status: newStatus
    });

  } catch (error) {

    console.error(
      "Subscription management failed:",
      error
    );

    return json({
      success: false,
      message: "Unable to manage subscription"
    }, 500);

  }
}
