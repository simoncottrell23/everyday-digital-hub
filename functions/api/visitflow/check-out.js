import {
  requireProductAccess,
  json
} from "../../_lib/auth.js";

export async function onRequestPost(context) {

  const request = context.request;

  // Require requests from the Hub website.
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

  if (!/^application\/json(?:\s*;|$)/i.test(contentType)) {
    return json({
      success: false,
      message: "JSON required"
    }, 415);
  }

  // Verify VisitFlow access.
  const auth = await requireProductAccess(
    context,
    "VisitFlow"
  );

  if (auth.error) {
    return auth.error;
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

  const visitId = body?.visit_id;

  if (
    !Number.isSafeInteger(visitId) ||
    visitId <= 0
  ) {
    return json({
      success: false,
      message: "Invalid visit ID"
    }, 400);
  }

  try {

    // Business ID is taken from the verified account.
    const businessId = auth.user.business_id;

    // Update only an active visit belonging
    // to this customer's business.
    const result = await context.env.DB.prepare(`
      UPDATE visitflow_visits
      SET
        status = 'checked_out',
        checked_out_at = CURRENT_TIMESTAMP,
        updated_at = CURRENT_TIMESTAMP
      WHERE id = ?
        AND business_id = ?
        AND status = 'checked_in'
    `)
      .bind(visitId, businessId)
      .run();

    if (result.meta.changes === 0) {
      return json({
        success: false,
        message:
          "Active visit not found or already checked out"
      }, 404);
    }

    return json({
      success: true,
      message: "Visitors checked out successfully",
      visit_id: visitId,
      business_id: businessId,
      status: "checked_out"
    });

  } catch (error) {

    console.error(
      "VisitFlow check-out failed:",
      error
    );

    return json({
      success: false,
      message: "Unable to check out visitors"
    }, 500);

  }
}
