export async function onRequestGet(context) {
  try {
    const { results } = await context.env.DB
      .prepare(`
        SELECT
          id,
          product_name,
          description,
          monthly_price
        FROM products
        WHERE status = ?
        ORDER BY id
      `)
      .bind("available")
      .all();

    return Response.json({
      success: true,
      products: results
    }, {
      headers: {
        "Cache-Control": "no-store"
      }
    });

  } catch (error) {
    console.error("Product catalogue error:", error);

    return Response.json({
      success: false,
      message: "Unable to load products"
    }, {
      status: 500
    });
  }
}
