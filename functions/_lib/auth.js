const TEAM_DOMAIN =
  "morning-salad-86d7.cloudflareaccess.com";

const AUD =
  "47c07449d8823e23cb1c03b8b780deb0ae9678ff72eb6ba497d3b192b6d23f24";

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function json(data, status = 200) {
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
      "Authentication failed:",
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
