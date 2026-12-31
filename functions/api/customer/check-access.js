import {
  requireBusinessUser,
  json
} from "../../_lib/auth.js";

export async function onRequestGet(context) {

  // Verify the customer and their business.
  const auth = await requireBusinessUser(context);

  if (auth.error) {
    return auth.error;
  }

  // Return limited, non-sensitive account information.
  return json({
    success: true,
    message: "Customer access authorised",
    user: {
      id: auth.user.id,
      name: auth.user.name,
      business_id: auth.user.business_id,
      business_name: auth.user.business_name,
      role: auth.user.role
    }
  });
}
