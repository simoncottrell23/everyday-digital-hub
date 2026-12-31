import {
  requireProductAccess,
  json
} from "../../_lib/auth.js";

const ALLOWED_DURATIONS = [30, 60, 90, 120];

export async function onRequestPost(context) {

  const request = context.request;

  // Require requests from the Hub website.
  const origin = request.headers.get("Origin");

  if (
    origin !==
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

  // Check customer, business and VisitFlow subscription.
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

    if (text.length > 2048) {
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

  const adults = body?.adults;
  const children = body?.children;
  const duration = body?.duration_minutes;

  if (
    !Number.isSafeInteger(adults) ||
    !Number.isSafeInteger(children) ||
    adults < 0 ||
    children < 0 ||
    adults + children < 1 ||
    adults + children > 100
  ) {
    return json({
      success: false,
      message: "Invalid visitor numbers"
    }, 400);
  }

  if (
    !Number.isSafeInteger(duration) ||
    (
      !ALLOWED_DURATIONS.includes(duration) &&
      (duration < 15 || duration > 480)
    )
  ) {
    return json({
      success: false,
      message: "Invalid session duration"
    }, 400);
  }

  try {

    const businessId = auth.user.business_id;

    const visitorReference =
      "VF-" + crypto.randomUUID();

    const result = await context.env.DB.prepare(`
      INSERT INTO visitflow_visits (
        business_id,
        visitor_reference,
        adults,
        children,
        expected_checkout_at,
        status
      )
      VALUES (
        ?,
        ?,
        ?,
        ?,
        datetime('now', '+' || ? || ' minutes'),
        'checked_in'
      )
    `)
      .bind(
        businessId,
        visitorReference,
        adults,
        children,
        duration
      )
      .run();

    return json({
      success: true,
      message: "Visitors checked in successfully",
      visit_id: result.meta.last_row_id,
      visitor_reference: visitorReference,
      business_id: businessId,
      adults,
      children,
      duration_minutes: duration,
      status: "checked_in"
    });

  } catch (error) {

    console.error(
      "VisitFlow check-in failed:",
      error
    );

    return json({
      success: false,
      message: "Unable to check in visitors"
    }, 500);

  }
}
