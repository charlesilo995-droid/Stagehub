const json = (data, status = 200) => new Response(JSON.stringify(data), {
  status,
  headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store" }
});

const readBody = async request => {
  try { return await request.json(); } catch { return null; }
};
const makeId = () => crypto.randomUUID();
const sha256 = async value => {
  const bytes = new TextEncoder().encode(value);
  const hash = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(hash)].map(x => x.toString(16).padStart(2, "0")).join("");
};
async function currentUser(request, db) {
  const cookie = request.headers.get("Cookie") || "";
  const match = cookie.match(/(?:^|;\\s*)__Host-stagehub_session=([a-f0-9]{64})/);
  if (!match) return null;
  const tokenHash = await sha256(match[1]);
  return db.prepare(`
    SELECT u.id, u.username, u.display_name AS displayName,
           u.avatar_url AS avatarUrl, u.bio
    FROM sessions s JOIN users u ON u.id = s.user_id
    WHERE s.token_hash = ? AND s.expires_at > ?
    LIMIT 1
  `).bind(tokenHash, Math.floor(Date.now() / 1000)).first();
}
const validMedia = value => typeof value === "string" && value.length <= 2048 &&
  (/^https:\\/\\//i.test(value) || /^\\/[^\\/]/.test(value));
const cleanText = (value, max) => typeof value === "string" ? value.trim().slice(0, max) : "";

export async function onRequest({ request, env }) {
  const url = new URL(request.url);
  const path = url.pathname.replace(/^\\/api\\/?/, "").replace(/\\/$/, "");
  const method = request.method.toUpperCase();
  const db = env.STAGEHUB_DB;
  if (!db) return json({ ok: false, error: "Database binding is missing." }, 503);
  if (method === "OPTIONS") return new Response(null, { status: 204 });

  try {
    if (method === "GET" && path === "health") {
      const result = await db.prepare("SELECT 1 AS healthy").first();
      return json({ ok: result?.healthy === 1, service: "Stage Hub API", database: "connected" });
    }

    if (method === "GET" && path === "feed") {
      const user = await currentUser(request, db);
      const followingOnly = url.searchParams.get("mode") === "following";
      if (followingOnly && !user) return json({ ok: false, error: "Sign in to view your Following feed." }, 401);
      const rows = await db.prepare(`
        SELECT p.id, p.media_url AS mediaUrl, p.media_type AS mediaType,
               p.caption, p.created_at AS createdAt, u.id AS userId,
               u.username, u.display_name AS displayName, u.avatar_url AS avatarUrl,
               (SELECT COUNT(*) FROM likes l WHERE l.post_id = p.id) AS likesCount,
               (SELECT COUNT(*) FROM comments c WHERE c.post_id = p.id) AS commentsCount,
               CASE WHEN ? IS NOT NULL AND EXISTS(
                 SELECT 1 FROM likes ml WHERE ml.post_id = p.id AND ml.user_id = ?
               ) THEN 1 ELSE 0 END AS isLiked,
               CASE WHEN ? IS NOT NULL AND EXISTS(
                 SELECT 1 FROM follows mf WHERE mf.follower_id = ? AND mf.following_id = u.id
               ) THEN 1 ELSE 0 END AS isFollowing
        FROM posts p JOIN users u ON u.id = p.user_id
        WHERE (? = 0 OR EXISTS(
          SELECT 1 FROM follows ff WHERE ff.follower_id = ? AND ff.following_id = p.user_id
        ) OR p.user_id = ?)
        ORDER BY p.created_at DESC LIMIT 50
      `).bind(user?.id || null, user?.id || null, user?.id || null, user?.id || null,
        followingOnly ? 1 : 0, user?.id || null, user?.id || null).all();
      return json({ ok: true, posts: rows.results || [] });
    }

    if (method === "GET" && path === "creators") {
      const user = await currentUser(request, db);
      const rows = await db.prepare(`
        SELECT u.id, u.username, u.display_name AS displayName,
               u.avatar_url AS avatarUrl, u.bio,
               (SELECT COUNT(*) FROM follows f WHERE f.following_id = u.id) AS followersCount,
               (SELECT COUNT(*) FROM posts p WHERE p.user_id = u.id) AS postsCount,
               CASE WHEN ? IS NOT NULL AND EXISTS(
                 SELECT 1 FROM follows mf WHERE mf.follower_id = ? AND mf.following_id = u.id
               ) THEN 1 ELSE 0 END AS isFollowing
        FROM users u WHERE (? IS NULL OR u.id != ?)
        ORDER BY followersCount DESC LIMIT 30
      `).bind(user?.id || null, user?.id || null, user?.id || null, user?.id || null).all();
      return json({ ok: true, creators: rows.results || [] });
    }

    if (method === "POST" && path === "posts") {
      const user = await currentUser(request, db);
      if (!user) return json({ ok: false, error: "Sign in before publishing." }, 401);
      const body = await readBody(request);
      const mediaUrl = body?.mediaUrl;
      const mediaType = body?.mediaType;
      const caption = cleanText(body?.caption, 2200);
      if (!validMedia(mediaUrl)) return json({ ok: false, error: "A valid permanent media URL is required." }, 400);
      if (!["image", "video"].includes(mediaType)) return json({ ok: false, error: "Media type must be image or video." }, 400);
      const id = makeId();
      await db.prepare("INSERT INTO posts (id, user_id, media_url, media_type, caption) VALUES (?, ?, ?, ?, ?)")
        .bind(id, user.id, mediaUrl, mediaType, caption).run();
      const created = await db.prepare("SELECT created_at AS createdAt FROM posts WHERE id = ?").bind(id).first();
      return json({ ok: true, post: { id, userId: user.id, mediaUrl, mediaType, caption, createdAt: created?.createdAt } }, 201);
    }

    const likeParts = path.split("/");\n    const likeMatch = likeParts.length === 3 && likeParts[0] === "posts" && likeParts[2] === "like" && /^[a-zA-Z0-9-]{1,64}$/.test(likeParts[1]) ? likeParts[1] : null;
    if (likeMatch && method === "POST") {
      const user = await currentUser(request, db);
      if (!user) return json({ ok: false, error: "Sign in to like posts." }, 401);
      const post = await db.prepare("SELECT id FROM posts WHERE id = ?").bind(likeMatch).first();
      if (!post) return json({ ok: false, error: "Post not found." }, 404);
      const existing = await db.prepare("SELECT post_id FROM likes WHERE post_id = ? AND user_id = ?").bind(post.id, user.id).first();
      if (existing) await db.prepare("DELETE FROM likes WHERE post_id = ? AND user_id = ?").bind(post.id, user.id).run();
      else await db.prepare("INSERT INTO likes (post_id, user_id) VALUES (?, ?)").bind(post.id, user.id).run();
      const count = await db.prepare("SELECT COUNT(*) AS count FROM likes WHERE post_id = ?").bind(post.id).first();
      return json({ ok: true, liked: !existing, likesCount: count?.count || 0 });
    }

    const commentParts = path.split("/");\n    const commentMatch = commentParts.length === 3 && commentParts[0] === "posts" && commentParts[2] === "comments" && /^[a-zA-Z0-9-]{1,64}$/.test(commentParts[1]) ? commentParts[1] : null;
    if (commentMatch && method === "GET") {
      const rows = await db.prepare(`
        SELECT c.id, c.body AS text, c.created_at AS createdAt,
               u.username, u.display_name AS displayName, u.avatar_url AS avatarUrl
        FROM comments c JOIN users u ON u.id = c.user_id
        WHERE c.post_id = ? ORDER BY c.created_at ASC LIMIT 100
      `).bind(commentMatch).all();
      return json({ ok: true, comments: rows.results || [] });
    }
    if (commentMatch && method === "POST") {
      const user = await currentUser(request, db);
      if (!user) return json({ ok: false, error: "Sign in to comment." }, 401);
      const body = await readBody(request);
      const comment = cleanText(body?.text, 1000);
      if (!comment) return json({ ok: false, error: "Write a comment first." }, 400);
      const post = await db.prepare("SELECT id FROM posts WHERE id = ?").bind(commentMatch[1]).first();
      if (!post) return json({ ok: false, error: "Post not found." }, 404);
      const id = makeId();
      await db.prepare("INSERT INTO comments (id, post_id, user_id, body) VALUES (?, ?, ?, ?)")
        .bind(id, post.id, user.id, comment).run();
      const created = await db.prepare("SELECT created_at AS createdAt FROM comments WHERE id = ?").bind(id).first();
      return json({ ok: true, comment: { id, text: comment, username: user.username, displayName: user.displayName, createdAt: created?.createdAt } }, 201);
    }

    const followParts = path.split("/");\n    const followMatch = followParts.length === 3 && followParts[0] === "users" && followParts[2] === "follow" && /^[a-zA-Z0-9-]{1,64}$/.test(followParts[1]) ? followParts[1] : null;
    if (followMatch && method === "POST") {
      const user = await currentUser(request, db);
      if (!user) return json({ ok: false, error: "Sign in to follow creators." }, 401);
      if (followMatch === user.id) return json({ ok: false, error: "You cannot follow yourself." }, 400);
      const target = await db.prepare("SELECT id FROM users WHERE id = ?").bind(followMatch[1]).first();
      if (!target) return json({ ok: false, error: "Creator not found." }, 404);
      const existing = await db.prepare("SELECT follower_id FROM follows WHERE follower_id = ? AND following_id = ?")
        .bind(user.id, target.id).first();
      if (existing) await db.prepare("DELETE FROM follows WHERE follower_id = ? AND following_id = ?").bind(user.id, target.id).run();
      else await db.prepare("INSERT INTO follows (follower_id, following_id) VALUES (?, ?)").bind(user.id, target.id).run();
      const count = await db.prepare("SELECT COUNT(*) AS count FROM follows WHERE following_id = ?").bind(target.id).first();
      return json({ ok: true, following: !existing, followersCount: count?.count || 0 });
    }

    return json({ ok: false, error: "Route not found." }, 404);
  } catch (error) {
    return json({ ok: false, error: "The request could not be completed." }, 500);
  }
}