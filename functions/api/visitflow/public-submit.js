const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store"
    }
  });

export async function onRequestPost(context) {

  const request = context.request;

  // This endpoint is not enabled for submissions yet.
  const configuredSecret =
    context.env.VISITFLOW_API_SECRET;

  if (!configuredSecret) {
    return json({
      success: false,
      message: "Service not configured"
    }, 503);
  }

  // Check the shared server-to-server secret.
  const suppliedSecret =
    request.headers.get("X-VisitFlow-Secret");

  if (!suppliedSecret || suppliedSecret !== configuredSecret) {
    return json({
      success: false,
      message: "Service authentication failed"
    }, 403);
  }

  return json({
    success: true,
    message: "VisitFlow service connection authorised",
    submissions_enabled: false
  });
}
