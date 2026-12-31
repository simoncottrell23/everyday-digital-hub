import { requireBusinessUser, json } from "../../_lib/auth.js";

export async function onRequestGet(context) {
  const auth = await requireBusinessUser(context);
  if (auth.error) return auth.error;

  try {
    const { results } = await context.env.DB.prepare(`
      SELECT p.id, p.product_name, p.description
      FROM subscriptions AS s
      INNER JOIN products AS p ON p.id = s.product_id
      WHERE s.business_id = ?
        AND s.status = 'active'
        AND p.status = 'available'
      ORDER BY p.product_name
    `).bind(auth.user.business_id).all();

    return json({
      success: true,
      account: {
        name: auth.user.name,
        business_name: auth.user.business_name,
        role: auth.user.role
      },
      products: results
    });
  } catch (error) {
    console.error('Customer dashboard error:', error);
    return json({ success: false, message: 'Unable to load customer dashboard' }, 500);
  }
}
