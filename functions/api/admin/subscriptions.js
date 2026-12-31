import {
  requirePlatformAdmin,
  json
} from "../../_lib/auth.js";

export async function onRequestGet(context) {

  // Verify platform administrator access.
  const auth = await requirePlatformAdmin(context);

  if (auth.error) {
    return auth.error;
  }

  try {

    const { results } = await context.env.DB.prepare(`
      SELECT
        s.id,
        s.business_id,
        b.business_name,
        s.product_id,
        p.product_name,
        s.status,
        s.started_at
      FROM subscriptions s
      INNER JOIN businesses b
        ON b.id = s.business_id
      INNER JOIN products p
        ON p.id = s.product_id
      ORDER BY
        b.business_name ASC,
        p.product_name ASC
      LIMIT 100
    `).all();

    return json({
      success: true,
      subscriptions: results
    });

  } catch (error) {

    console.error(
      "Subscription list failed:",
      error
    );

    return json({
      success: false,
      message: "Unable to load subscriptions"
    }, 500);

  }
}
