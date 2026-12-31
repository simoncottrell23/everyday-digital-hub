// ==========================================
// EVERYDAY DIGITAL HUB
// SHARED AUTHENTICATION & AUTHORISATION
// ==========================================

const TEAM_DOMAIN =
  "morning-salad-86d7.cloudflareaccess.com";

const AUD =
  "47c07449d8823e23cb1c03b8b780deb0ae9678ff72eb6ba497d3b192b6d23f24";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

// ==========================================
// JSON RESPONSE HELPER
// ==========================================

export function json(data, status = 200) {
  return Response.json(data, {
    status,
    headers: {
      "Cache-Control": "no-store"
    }
  });
}

// ==========================================
// BASE64 URL DECODING
// ==========================================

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

// ==========================================
// VERIFY CLOUDFLARE ACCESS TOKEN
// ==========================================

async function verifyAccessToken(token) {
  const parts = token.split(".");

  if (parts.length !== 3) {
    throw new Error("Invalid token");
  }

  const header = JSON.parse(
    decoder.decode(decodeBase64Url(parts[0]))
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

  if (!Array.isArray(keys)) {
    throw new Error("Invalid verification keys");
  }

  const jwk = keys.find(
    key =>
      key.kid === header.kid &&
      key.kty === "RSA" &&
      key.use !== "enc"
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
    encoder.encode(`${parts[0]}.${parts[1]}`)
  );

  if (!valid) {
    throw new Error("Invalid signature");
  }

  const payload = JSON.parse(
    decoder.decode(decodeBase64Url(parts[1]))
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

// ==========================================
// PLATFORM ADMINISTRATOR AUTHENTICATION
// ==========================================

export async function requirePlatformAdmin(context) {
  const token = context.request.headers.get(
    "Cf-Access-Jwt-Assertion"
  );

  if (!token) {
    return {
      error: json({
        success: false,
        message: "Authentication required"
      }, 401)
    };
  }

  let identity;

  try {
    identity = await verifyAccessToken(token);
  } catch (error) {
    console.error(
      "Administrator authentication failed:",
      error.message
    );

    return {
      error: json({
        success: false,
        message: "Invalid authentication"
      }, 401)
    };
  }

  try {
    const admin = await context.env.DB.prepare(`
      SELECT
        id,
        role,
        status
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
      return {
        error: json({
          success: false,
          message: "Administrator access required"
        }, 403)
      };
    }

    return {
      admin,
      identity
    };

  } catch (error) {
    console.error(
      "Administrator lookup failed:",
      error
    );

    return {
      error: json({
        success: false,
        message: "Unable to verify administrator"
      }, 500)
    };
  }
}

// ==========================================
// CUSTOMER / BUSINESS AUTHENTICATION
// ==========================================

export async function requireBusinessUser(context) {
  const token = context.request.headers.get(
    "Cf-Access-Jwt-Assertion"
  );

  if (!token) {
    return {
      error: json({
        success: false,
        message: "Authentication required"
      }, 401)
    };
  }

  let identity;

  try {
    identity = await verifyAccessToken(token);
  } catch (error) {
    console.error(
      "Customer authentication failed:",
      error.message
    );

    return {
      error: json({
        success: false,
        message: "Invalid authentication"
      }, 401)
    };
  }

  try {
    const account = await context.env.DB.prepare(`
      SELECT
        u.id,
        u.full_name,
        u.email,
        u.business_id,
        u.role,
        u.status AS user_status,
        b.business_name,
        b.status AS business_status
      FROM users u
      INNER JOIN businesses b
        ON b.id = u.business_id
      WHERE LOWER(TRIM(u.email)) = ?
    `)
      .bind(identity.email.trim().toLowerCase())
      .first();

    if (!account) {
      return {
        error: json({
          success: false,
          message: "Customer account not found"
        }, 403)
      };
    }

    // Check individual user status.
    if (account.user_status !== "active") {
      return {
        error: json({
          success: false,
          message: "Customer account is not active"
        }, 403)
      };
    }

    // Check business status.
    if (account.business_status !== "active") {
      return {
        error: json({
          success: false,
          message: "Business account is not active"
        }, 403)
      };
    }

    // Only approved customer roles are allowed.
    const allowedRoles = [
      "business_admin",
      "staff"
    ];

    if (!allowedRoles.includes(account.role)) {
      return {
        error: json({
          success: false,
          message: "Customer access not permitted"
        }, 403)
      };
    }

    return {
      user: {
        id: account.id,
        name: account.full_name,
        email: account.email,
        business_id: account.business_id,
        business_name: account.business_name,
        role: account.role
      },
      identity
    };

  } catch (error) {
    console.error(
      "Customer authorisation failed:",
      error
    );

    return {
      error: json({
        success: false,
        message: "Unable to verify customer access"
      }, 500)
    };
  }
}

// ==========================================
// PRODUCT SUBSCRIPTION AUTHORISATION
// ==========================================

export async function requireProductAccess(
  context,
  productName
) {

  // First verify the customer and business.
  const auth = await requireBusinessUser(context);

  if (auth.error) {
    return auth;
  }

  // Validate the requested product name.
  if (
    typeof productName !== "string" ||
    !productName.trim()
  ) {
    return {
      error: json({
        success: false,
        message: "Invalid product"
      }, 400)
    };
  }

  try {

    // Check whether the business has an
    // active subscription to this product.
    const subscription = await context.env.DB.prepare(`
      SELECT
        s.id,
        s.status,
        p.product_name
      FROM subscriptions s
      INNER JOIN products p
        ON p.id = s.product_id
      WHERE s.business_id = ?
        AND p.product_name = ?
        AND s.status = 'active'
        AND p.status = 'available'
      LIMIT 1
    `)
      .bind(
        auth.user.business_id,
        productName.trim()
      )
      .first();

    if (!subscription) {
      return {
        error: json({
          success: false,
          message: "Product subscription required"
        }, 403)
      };
    }

    return {
      user: auth.user,
      identity: auth.identity,
      subscription
    };

  } catch (error) {

    console.error(
      "Product authorisation failed:",
      error
    );

    return {
      error: json({
        success: false,
        message: "Unable to verify product access"
      }, 500)
    };
  }
}
