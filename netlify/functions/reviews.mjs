import { createHash, randomUUID, timingSafeEqual } from "node:crypto";
import { getStore } from "@netlify/blobs";

// Huella (SHA-256) de la clave privada del dueño. La clave no está en este repositorio.
const OWNER_KEY_HASH = "6e21b77c2ed52de340dcd085eed4d4a1a86701dd1029de1867c7642e948c9b0c";

const COOKIE = "chefale_owner";
const MAX_SHOWN = 100;
const MAX_PER_HOUR = 3;
const HOUR = 60 * 60 * 1000;

const open = (name) => getStore({ name, consistency: "strong" });
const json = (body, status = 200, headers = {}) =>
  Response.json(body, { status, headers: { "Cache-Control": "no-store", ...headers } });
const sha = (value) => createHash("sha256").update(value).digest();

const isKey = (key) =>
  typeof key === "string" && timingSafeEqual(sha(key), Buffer.from(OWNER_KEY_HASH, "hex"));

function isOwner(req) {
  const match = (req.headers.get("cookie") || "").match(new RegExp(`(?:^|; )${COOKIE}=([^;]+)`));
  return !!match && isKey(match[1]);
}

async function list(name) {
  const store = open(name);
  const { blobs } = await store.list();
  // Las claves empiezan con la fecha: orden inverso = más recientes primero.
  const keys = blobs.map((b) => b.key).sort().reverse().slice(0, MAX_SHOWN);
  const items = await Promise.all(
    keys.map(async (id) => {
      const r = await store.get(id, { type: "json" });
      return r && { id, ...r };
    }),
  );
  return items.filter(Boolean);
}

async function submit(data, context) {
  const name = typeof data.name === "string" ? data.name.trim() : "";
  const text = typeof data.text === "string" ? data.text.trim() : "";
  const { stars } = data;
  if (!name || name.length > 60 || !text || text.length > 800 ||
      !Number.isInteger(stars) || stars < 1 || stars > 5)
    return json({ error: "invalid" }, 400);

  // "website" es un campo invisible: solo lo llenan los robots.
  if (data.website || /https?:|www\./i.test(name + " " + text))
    return json({ error: "links" }, 422);

  const limits = open("review-limits");
  const who = sha(context?.ip || "unknown").toString("hex");
  const now = Date.now();
  const recent = ((await limits.get(who, { type: "json" })) || []).filter((t) => now - t < HOUR);
  if (recent.length >= MAX_PER_HOUR) return json({ error: "limit" }, 429);
  await limits.setJSON(who, [...recent, now]);

  const date = new Date(now).toISOString();
  const id = `${date.replace(/[:.]/g, "-")}_${randomUUID().slice(0, 8)}`;
  await open("pending").setJSON(id, { name, stars, text, date });
  return json({ id }, 201);
}

async function approve(id) {
  const review = await open("pending").get(id, { type: "json" });
  if (!review) return json({ error: "missing" }, 404);
  await open("reviews").setJSON(id, review);
  await open("pending").delete(id);
  return json({ ok: true });
}

async function remove(id) {
  await open("pending").delete(id);
  await open("reviews").delete(id);
  return json({ ok: true });
}

export default async (req, context) => {
  try {
    if (req.method === "GET") {
      if (!new URL(req.url).searchParams.has("admin")) return json(await list("reviews"));
      if (!isOwner(req)) return json({ error: "owner" }, 401);
      const [pending, published] = await Promise.all([list("pending"), list("reviews")]);
      return json({ pending, published });
    }
    if (req.method !== "POST") return json({ error: "method" }, 405);
    if (!(req.headers.get("content-type") || "").includes("application/json"))
      return json({ error: "invalid" }, 415);

    const data = await req.json().catch(() => null);
    if (!data || typeof data !== "object") return json({ error: "invalid" }, 400);
    if (!data.action) return await submit(data, context);

    if (data.action === "login") {
      if (!isKey(data.key)) return json({ error: "owner" }, 401);
      return json({ ok: true }, 200, {
        "Set-Cookie": `${COOKIE}=${data.key}; Path=/; Max-Age=34560000; HttpOnly; Secure; SameSite=Strict`,
      });
    }
    if (!isOwner(req)) return json({ error: "owner" }, 401);
    if (typeof data.id !== "string" || !/^[\w-]{10,60}$/.test(data.id))
      return json({ error: "invalid" }, 400);
    if (data.action === "approve") return await approve(data.id);
    if (data.action === "remove") return await remove(data.id);
    return json({ error: "invalid" }, 400);
  } catch (err) {
    console.error(err);
    return json({ error: "server" }, 500);
  }
};
