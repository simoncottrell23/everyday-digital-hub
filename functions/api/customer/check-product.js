import {
  requireProductAccess,
  json
} from "../../_lib/auth.js";

export async function onRequestGet(context) {

  // Check customer, business and subscription.
  const auth = await requireProductAccess(
    context,
    "VisitFlow"
  );

  if (auth.error) {
    return auth.error;
  }

  return json({
    success: true,
    message: "VisitFlow access authorised",
    product: auth.subscription.product_name,
    business_id: auth.user.business_id,
    role: auth.user.role
  });
}
