const TEAM_DOMAIN =
  "morning-salad-86d7.cloudflareaccess.com";

const AUD =
  "47c07449d8823e23cb1c03b8b780deb0ae9678ff72eb6ba497d3b192b6d23f24";

function json(data, status = 200) {
  return Response.json(data, {
    status,
    headers: {
      "Cache-Control": "no-store"
    }
  });
}

function decodeBase64Url(value) {
  const base64 = value
    .replace(/-/g, "+")
    .replace(/_/g, "/");

  const padded = base64.padEnd(
    Math.ceil(base64.length / 4) * 4,
    "="
  );

  return Uint8Array.from(
    atob(padded),
    character => character.charCodeAt(0)
  );
}

async function verifyAccessToken(token) {
  const parts = token.split(".");

  if (parts.length !== 3) {
    throw new Error("Invalid token");
  }

  const header = JSON.parse(
    new TextDecoder().decode(
      decodeBase64Url(parts[0])
    )
  );

  if (header.alg !== "RS256" || !header.kid) {
    throw new Error("Unsupported token");
  }

  const response = await fetch(
    `https://${TEAM_DOMAIN}/cdn-cgi/access/certs`
  );

  if (!response.ok) {
    throw new Error("Verification keys unavailable");
  }

  const { keys } = await response.json();

  const jwk = keys.find(
    key =>
      key.kid === header.kid &&
      key.kty === "RSA"
  );

  if (!jwk) {
    throw new Error("Unknown signing key");
  }

  const key = await crypto.subtle.importKey(
    "jwk",
    jwk,
    {
      name: "RSASSA-PKCS1-v1_5",
      hash: "SHA-256"
    },
    false,
    ["verify"]
  );

  const valid = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    key,
    decodeBase64Url(parts[2]),
    new TextEncoder().encode(
      `${parts[0]}.${parts[1]}`
    )
  );

  if (!valid) {
    throw new Error("Invalid signature");
  }

  const payload = JSON.parse(
    new TextDecoder().decode(
      decodeBase64Url(parts[1])
    )
  );

  const now = Math.floor(Date.now() / 1000);

  if (
    payload.iss !== `https://${TEAM_DOMAIN}` ||
    !Array.isArray(payload.aud) ||
    !payload.aud.includes(AUD) ||
    typeof payload.exp !== "number" ||
    payload.exp <= now ||
    typeof payload.nbf !== "number" ||
    payload.nbf > now ||
    typeof payload.email !== "string" ||
    !payload.email.trim()
  ) {
    throw new Error("Invalid token claims");
  }

  return payload;
}

export async function onRequestPost(context) {
  const request = context.request;

  // Only accept requests from our Hub.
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

  if (!contentType.toLowerCase().startsWith(
    "application/json"
  )) {
    return json({
      success: false,
      message: "JSON required"
    }, 415);
  }

  const token = request.headers.get(
    "Cf-Access-Jwt-Assertion"
  );

  if (!token) {
    return json({
      success: false,
      message: "Authentication required"
    }, 401);
  }

  let identity;

  try {
    identity = await verifyAccessToken(token);
  } catch (error) {
    console.error(
      "Authentication failed:",
      error.message
    );

    return json({
      success: false,
      message: "Invalid authentication"
    }, 401);
  }

  try {
    // Verify administrator permissions.
    const admin = await context.env.DB.prepare(`
      SELECT id, role, status
      FROM users
      WHERE LOWER(TRIM(email)) = ?
    `)
      .bind(identity.email.trim().toLowerCase())
      .first();

    if (
      !admin ||
      admin.status !== "active" ||
      admin.role !== "platform_admin"
    ) {
      return json({
        success: false,
        message: "Administrator access required"
      }, 403);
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

    const body = await request.json();

    if (
      !body ||
      typeof body !== "object" ||
      Array.isArray(body)
    ) {
      return json({
        success: false,
        message: "Invalid user details"
      }, 400);
    }

    const fullName =
      typeof body.full_name === "string"
        ? body.full_name.trim()
        : "";

    const email =
      typeof body.email === "string"
        ? body.email.trim().toLowerCase()
        : "";

    const role = body.role;

    const businessId = body.business_id;

    if (
      fullName.length < 2 ||
      fullName.length > 100
    ) {
      return json({
        success: false,
        message: "Enter a valid full name"
      }, 400);
    }

    if (
      email.length > 254 ||
      !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)
    ) {
      return json({
        success: false,
        message: "Enter a valid email address"
      }, 400);
    }

    const allowedRoles = [
      "business_admin",
      "staff"
    ];

    if (!allowedRoles.includes(role)) {
      return json({
        success: false,
        message: "Invalid customer role"
      }, 400);
    }

    if (
      !Number.isSafeInteger(businessId) ||
      businessId <= 0
    ) {
      return json({
        success: false,
        message: "Select a valid business"
      }, 400);
    }

    // Confirm the business exists.
    const business = await context.env.DB.prepare(`
      SELECT id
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

    // Create a suspended account initially.
    const result = await context.env.DB.prepare(`
      INSERT INTO users (
        email,
        full_name,
        business_id,
        role,
        status
      )
      VALUES (?, ?, ?, ?, 'suspended')
    `)
      .bind(
        email,
        fullName,
        businessId,
        role
      )
      .run();

    return json({
      success: true,
      message: "Customer user created",
      user: {
        id: result.meta.last_row_id,
        full_name: fullName,
        email,
        business_id: businessId,
        role,
        status: "suspended"
      }
    }, 201);

  } catch (error) {
    console.error("Create user failed:", error);

    if (
      error.message?.includes(
        "UNIQUE constraint failed"
      )
    ) {
      return json({
        success: false,
        message: "Email already registered"
      }, 409);
    }

    if (error instanceof SyntaxError) {
      return json({
        success: false,
        message: "Invalid JSON"
      }, 400);
    }

    return json({
      success: false,
      message: "Unable to create user"
    }, 500);
  }
}
