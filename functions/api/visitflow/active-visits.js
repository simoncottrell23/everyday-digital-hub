import {
  requireProductAccess,
  json
} from "../../_lib/auth.js";

export async function onRequestGet(context) {

  const auth = await requireProductAccess(
    context,
    "VisitFlow"
  );

  if (auth.error) {
    return auth.error;
  }

  try {

    const businessId = auth.user.business_id;

    const { results } = await context.env.DB.prepare(`
      SELECT
        id,
        visitor_reference,
        adults,
        children,
        checked_in_at,
        expected_checkout_at,
        CASE
          WHEN expected_checkout_at IS NOT NULL
           AND expected_checkout_at < CURRENT_TIMESTAMP
          THEN 1
          ELSE 0
        END AS overdue
      FROM visitflow_visits
      WHERE business_id = ?
        AND status = 'checked_in'
      ORDER BY checked_in_at ASC
      LIMIT 200
    `)
      .bind(businessId)
      .all();

    return json({
      success: true,
      business_id: businessId,
      visits: results
    });

  } catch (error) {

    console.error(
      "VisitFlow active visits failed:",
      error
    );

    return json({
      success: false,
      message: "Unable to load active visits"
    }, 500);

  }
}
