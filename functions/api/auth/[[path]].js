const json = (data, status = 200, headers = {}) => new Response(JSON.stringify(data), {
  status,
  headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers }
});
const COOKIE = "__Host-stagehub_session";
const encoder = new TextEncoder();
const toHex = bytes => [...new Uint8Array(bytes)].map(b => b.toString(16).padStart(2, "0")).join("");
const fromHex = value => new Uint8Array((value.match(/.{2}/g) || []).map(x => parseInt(x, 16)));
const randomHex = length => toHex(crypto.getRandomValues(new Uint8Array(length)));
async function sha256(value) {
  return toHex(await crypto.subtle.digest("SHA-256", encoder.encode(value)));
}
async function passwordHash(password, saltHex) {
  const key = await crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", salt: fromHex(saltHex), iterations: 210000, hash: "SHA-256" }, key, 256);
  return toHex(bits);
}
function cookieValue(request) {
  const header = request.headers.get("Cookie") || "";
  const match = header.split(";").map(x => x.trim()).find(x => x.startsWith(COOKIE + "="));
  return match ? match.slice(COOKIE.length + 1) : "";
}
function sessionCookie(token, maxAge) {
  return `${COOKIE}=${token}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAge}`;
}
async function readBody(request) {
  try { return await request.json(); } catch { return null; }
}
async function createSession(db, userId) {
  const token = randomHex(32);
  const expires = Math.floor(Date.now() / 1000) + 60 * 60 * 24 * 30;
  await db.prepare("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)")
    .bind(await sha256(token), userId, expires).run();
  return token;
}
async function currentUser(request, db) {
  const token = cookieValue(request);
  if (!token) return null;
  const tokenHash = await sha256(token);
  const row = await db.prepare(`
    SELECT u.id, u.username, u.display_name AS displayName, u.avatar_url AS avatarUrl, u.bio
    FROM sessions s JOIN users u ON u.id = s.user_id
    WHERE s.token_hash = ? AND s.expires_at > ?
  `).bind(tokenHash, Math.floor(Date.now() / 1000)).first();
  return row || null;
}

export async function onRequest({ request, env }) {
  const url = new URL(request.url);
  const route = url.pathname.replace(/^\/api\/auth\/?/, "");
  const db = env.STAGEHUB_DB;
  if (!db) return json({ ok: false, error: "Account service is not configured." }, 503);

  try {
    if (request.method === "GET" && route === "me") {
      const user = await currentUser(request, db);
      return json({ ok: true, user });
    }

    if (request.method === "POST" && route === "register") {
      const body = await readBody(request);
      if (!body || typeof body !== "object") return json({ ok: false, error: "Enter your account details." }, 400);
      const username = String(body.username || "").trim().toLowerCase();
      const displayName = String(body.displayName || "").trim().slice(0, 50);
      const password = String(body.password || "");
      if (!/^[a-z0-9_]{3,20}$/.test(username)) return json({ ok: false, error: "Username must be 3–20 characters using letters, numbers or underscores." }, 400);
      if (displayName.length < 2) return json({ ok: false, error: "Display name must contain at least 2 characters." }, 400);
      if (password.length < 10 || password.length > 128) return json({ ok: false, error: "Password must be between 10 and 128 characters." }, 400);
      const exists = await db.prepare("SELECT id FROM users WHERE lower(username) = ?").bind(username).first();
      if (exists) return json({ ok: false, error: "That username is already taken." }, 409);
      const id = crypto.randomUUID();
      const salt = randomHex(16);
      const hash = await passwordHash(password, salt);
      await db.prepare("INSERT INTO users (id, username, display_name, password_hash, password_salt) VALUES (?, ?, ?, ?, ?)")
        .bind(id, username, displayName, hash, salt).run();
      const token = await createSession(db, id);
      return json({ ok: true, user: { id, username, displayName, avatarUrl: null, bio: "" } }, 201, {
        "set-cookie": sessionCookie(token, 60 * 60 * 24 * 30)
      });
    }

    if (request.method === "POST" && route === "login") {
      const body = await readBody(request);
      const username = String(body?.username || "").trim().toLowerCase();
      const password = String(body?.password || "");
      if (!username || !password) return json({ ok: false, error: "Enter your username and password." }, 400);
      const user = await db.prepare("SELECT id, username, display_name AS displayName, avatar_url AS avatarUrl, bio, password_hash, password_salt FROM users WHERE lower(username) = ?")
        .bind(username).first();
      if (!user?.password_hash || !user?.password_salt) return json({ ok: false, error: "Username or password is incorrect." }, 401);
      const candidate = await passwordHash(password, user.password_salt);
      if (candidate !== user.password_hash) return json({ ok: false, error: "Username or password is incorrect." }, 401);
      const token = await createSession(db, user.id);
      delete user.password_hash;
      delete user.password_salt;
      return json({ ok: true, user }, 200, { "set-cookie": sessionCookie(token, 60 * 60 * 24 * 30) });
    }

    if (request.method === "POST" && route === "logout") {
      const token = cookieValue(request);
      if (token) await db.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(await sha256(token)).run();
      return json({ ok: true }, 200, { "set-cookie": sessionCookie("", 0) });
    }

    return json({ ok: false, error: "Authentication route not found." }, 404);
  } catch (error) {
    return json({ ok: false, error: "The account request could not be completed. Please try again." }, 500);
  }
}