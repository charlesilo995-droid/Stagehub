const json = (data, status = 200) => new Response(JSON.stringify(data), {
  status,
  headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" }
});

export async function onRequest({ request, env }) {
  const url = new URL(request.url);
  const path = url.pathname.replace(/^\/api\/?/, "");
  if (!env.STAGEHUB_DB) return json({ ok: false, error: "Database binding is missing." }, 503);

  try {
    if (request.method === "GET" && path === "health") {
      const result = await env.STAGEHUB_DB.prepare("SELECT 1 AS healthy").first();
      return json({ ok: result?.healthy === 1, service: "Stage Hub API", database: "connected" });
    }

    if (request.method === "GET" && path === "feed") {
      const rows = await env.STAGEHUB_DB.prepare(`
        SELECT p.id, p.media_url AS mediaUrl, p.media_type AS mediaType,
               p.caption, p.created_at AS createdAt, u.id AS userId,
               u.username, u.display_name AS displayName, u.avatar_url AS avatarUrl,
               (SELECT COUNT(*) FROM likes l WHERE l.post_id = p.id) AS likesCount,
               (SELECT COUNT(*) FROM comments c WHERE c.post_id = p.id) AS commentsCount
        FROM posts p JOIN users u ON u.id = p.user_id
        ORDER BY p.created_at DESC LIMIT 40
      `).all();
      return json({ ok: true, posts: rows.results || [] });
    }

    if (request.method === "GET" && path === "creators") {
      const rows = await env.STAGEHUB_DB.prepare(`
        SELECT u.id, u.username, u.display_name AS displayName,
               u.avatar_url AS avatarUrl, u.bio,
               (SELECT COUNT(*) FROM follows f WHERE f.following_id = u.id) AS followersCount,
               (SELECT COUNT(*) FROM posts p WHERE p.user_id = u.id) AS postsCount
        FROM users u ORDER BY followersCount DESC LIMIT 30
      `).all();
      return json({ ok: true, creators: rows.results || [] });
    }

    if (request.method === "OPTIONS") return new Response(null, { status: 204 });
    return json({ ok: false, error: "Route not found." }, 404);
  } catch (error) {
    return json({ ok: false, error: "The request could not be completed." }, 500);
  }
}