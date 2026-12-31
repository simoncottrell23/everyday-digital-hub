import {
  requirePlatformAdmin,
  json
} from "../../_lib/auth.js";

export async function onRequestGet(context) {

  const auth = await requirePlatformAdmin(context);

  if (auth.error) {
    return auth.error;
  }

  try {

    const { results } = await context.env.DB
      .prepare(`
        SELECT
          id,
          business_name,
          contact_email,
          phone,
          status,
          created_at
        FROM businesses
        ORDER BY business_name ASC
        LIMIT 100
      `)
      .all();

    return json({
      success: true,
      businesses: results
    });

  } catch (error) {

    console.error(
      "Unable to retrieve businesses:",
      error
    );

    return json({
      success: false,
      message: "Unable to load businesses"
    }, 500);

  }
}
