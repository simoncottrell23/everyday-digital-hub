import {
  requireProductAccess,
  json
} from "../../_lib/auth.js";

export async function onRequestGet(context) {

  // Verify the customer has VisitFlow access.
  const auth = await requireProductAccess(
    context,
    "VisitFlow"
  );

  if (auth.error) {
    return auth.error;
  }

  try {

    // Business ID comes from the verified account,
    // never from the browser request.
    const businessId = auth.user.business_id;

    const result = await context.env.DB.prepare(`
      SELECT
        COUNT(*) AS active_visits,
        COALESCE(SUM(adults), 0) AS adults_on_site,
        COALESCE(SUM(children), 0) AS children_on_site,
        COALESCE(SUM(adults + children), 0) AS total_people,
        COALESCE(SUM(
          CASE
            WHEN expected_checkout_at IS NOT NULL
             AND expected_checkout_at < CURRENT_TIMESTAMP
            THEN 1
            ELSE 0
          END
        ), 0) AS overdue_visits
      FROM visitflow_visits
      WHERE business_id = ?
        AND status = 'checked_in'
    `)
      .bind(businessId)
      .first();

    return json({
      success: true,
      business_id: businessId,
      occupancy: {
        active_visits: result.active_visits,
        adults_on_site: result.adults_on_site,
        children_on_site: result.children_on_site,
        total_people: result.total_people,
        overdue_visits: result.overdue_visits
      }
    });

  } catch (error) {

    console.error(
      "VisitFlow occupancy failed:",
      error
    );

    return json({
      success: false,
      message: "Unable to load occupancy"
    }, 500);

  }
}
