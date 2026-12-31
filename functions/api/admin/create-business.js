import {
  requirePlatformAdmin,
  json
} from "../../_lib/auth.js";

export async function onRequestPost(context) {

  const request = context.request;

  // Check the request came from our Hub.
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

  // Verify platform administrator.
  const auth = await requirePlatformAdmin(context);

  if (auth.error) {
    return auth.error;
  }

  try {

    const body = await request.json();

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

    // Check for an existing business.
    const existing = await context.env.DB.prepare(`
      SELECT id
      FROM businesses
      WHERE LOWER(TRIM(business_name)) = ?
    `)
      .bind(businessName.toLowerCase())
      .first();

    if (existing) {
      return json({
        success: false,
        message: "Business already registered"
      }, 409);
    }

    // New businesses start as demonstrations.
    const result = await context.env.DB.prepare(`
      INSERT INTO businesses (
        business_name,
        contact_email,
        phone,
        status
      )
      VALUES (?, ?, ?, 'demo')
    `)
      .bind(
        businessName,
        contactEmail || null,
        phone || null
      )
      .run();

    return json({
      success: true,
      message: "Business created successfully",
      business: {
        id: result.meta.last_row_id,
        business_name: businessName,
        contact_email: contactEmail || null,
        phone: phone || null,
        status: "demo"
      }
    }, 201);

  } catch (error) {

    console.error(
      "Business creation failed:",
      error
    );

    if (error instanceof SyntaxError) {
      return json({
        success: false,
        message: "Invalid JSON"
      }, 400);
    }

    return json({
      success: false,
      message: "Unable to create business"
    }, 500);

  }
}
