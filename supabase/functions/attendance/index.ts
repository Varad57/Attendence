// Supabase Edge Function: attendance
// Routes (all under /functions/v1/attendance):
//   POST /mark    public   student marks attendance
//   GET  /ping    admin    check admin password
//   POST /start   admin    open a session {minutes, lat, lng, radius}
//   GET  /qr      admin    ?id=<session>  -> current rotating token
//   GET  /export  admin    ?date=YYYY-MM-DD -> attendance rows for that day
//
// Secrets to set:  ADMIN_PASSWORD   (and optionally ALLOWED_ORIGIN = your Vercel URL)
// SUPABASE_URL and the secret key are provided to the function automatically.

import { createClient } from "npm:@supabase/supabase-js@2";

const SLOT_SECONDS = 30; // QR token changes every 30 s
const enc = new TextEncoder();

// --- Supabase client (uses the server-side secret key, bypasses RLS) ---
function getSecretKey(): string {
  const keys = Deno.env.get("SUPABASE_SECRET_KEYS");
  if (keys) {
    try {
      const k = JSON.parse(keys)["default"];
      if (k) return k;
    } catch (_) { /* fall through to legacy key */ }
  }
  return Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!;
}
const db = createClient(Deno.env.get("SUPABASE_URL")!, getSecretKey(), {
  auth: { persistSession: false },
});

const ADMIN_PASSWORD = Deno.env.get("ADMIN_PASSWORD");
const cors = {
  "Access-Control-Allow-Origin": Deno.env.get("ALLOWED_ORIGIN") ?? "*",
  "Access-Control-Allow-Headers": "content-type, x-admin-password, authorization, apikey",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
};
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), {
    status,
    headers: { ...cors, "Content-Type": "application/json", "Cache-Control": "no-store" },
  });

// --- helpers ---
function safeEqual(a: string, b: string): boolean {
  const x = enc.encode(a), y = enc.encode(b);
  let diff = x.length ^ y.length;
  for (let i = 0; i < Math.max(x.length, y.length); i++) diff |= (x[i] ?? 0) ^ (y[i] ?? 0);
  return diff === 0;
}

function isAdmin(req: Request): boolean {
  if (!ADMIN_PASSWORD) return false;
  return safeEqual(req.headers.get("x-admin-password") ?? "", ADMIN_PASSWORD);
}

async function makeToken(secret: string, sid: number, slot: number): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"],
  );
  const sig = new Uint8Array(await crypto.subtle.sign("HMAC", key, enc.encode(`${sid}:${slot}`)));
  return Array.from(sig).map((b) => b.toString(16).padStart(2, "0")).join("").slice(0, 16);
}

async function tokenValid(s: { id: number; secret: string }, token: string): Promise<boolean> {
  const slot = Math.floor(Date.now() / 1000 / SLOT_SECONDS);
  // accept current and previous slot so a slow scan still works
  for (const x of [slot, slot - 1]) {
    if (safeEqual(token, await makeToken(s.secret, s.id, x))) return true;
  }
  return false;
}

function haversine(lat1: number, lon1: number, lat2: number, lon2: number): number {
  const R = 6371000, rad = (d: number) => (d * Math.PI) / 180;
  const dp = rad(lat2 - lat1), dl = rad(lon2 - lon1);
  const a = Math.sin(dp / 2) ** 2 +
    Math.cos(rad(lat1)) * Math.cos(rad(lat2)) * Math.sin(dl / 2) ** 2;
  return 2 * R * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
}

const istDay = () => new Date().toLocaleDateString("en-CA", { timeZone: "Asia/Kolkata" }); // YYYY-MM-DD

// --- handlers ---
async function mark(req: Request): Promise<Response> {
  const d = await req.json().catch(() => ({}));
  const name = String(d.name ?? "").trim().slice(0, 100);
  const device = String(d.deviceId ?? "").trim().slice(0, 100);
  const sid = Number(d.sessionId), lat = Number(d.lat), lng = Number(d.lng);
  if (!name || !device || !Number.isInteger(sid) || !Number.isFinite(lat) || !Number.isFinite(lng)) {
    return json({ message: "Invalid request" }, 400);
  }

  const { data: s } = await db.from("sessions").select("*").eq("id", sid).maybeSingle();
  if (!s) return json({ message: "Invalid session" }, 400);

  const now = Math.floor(Date.now() / 1000);
  if (now < s.start_ts || now > s.end_ts) return json({ message: "Session is closed" }, 400);
  if (!(await tokenValid(s, String(d.token ?? "")))) {
    return json({ message: "QR expired - scan the screen again" }, 400);
  }

  const dist = haversine(s.lat, s.lng, lat, lng);
  if (dist > s.radius) return json({ message: "You are outside the allowed area" }, 403);

  const { error } = await db.from("attendance").insert({
    session_id: sid, name, device_id: device, lat, lng, distance: dist, day: istDay(),
  });
  if (error?.code === "23505") {
    return json({ message: "Attendance already marked from this device today" }, 409);
  }
  if (error) throw error;
  return json({ message: `Attendance marked for ${name}` });
}

async function start(req: Request): Promise<Response> {
  const d = await req.json().catch(() => ({}));
  const minutes = Number(d.minutes), lat = Number(d.lat), lng = Number(d.lng), radius = Number(d.radius);
  if (![minutes, lat, lng, radius].every(Number.isFinite) || minutes <= 0 || radius <= 0) {
    return json({ message: "Enter valid duration, location and radius" }, 400);
  }
  const now = Math.floor(Date.now() / 1000);
  const { data, error } = await db.from("sessions").insert({
    start_ts: now,
    end_ts: now + Math.round(minutes * 60),
    lat, lng,
    radius: Math.round(radius),
    secret: crypto.randomUUID().replaceAll("-", ""),
  }).select("id, end_ts").single();
  if (error) throw error;
  return json({ id: data.id, endTs: data.end_ts });
}

async function qr(url: URL): Promise<Response> {
  const sid = Number(url.searchParams.get("id"));
  const { data: s } = await db.from("sessions").select("*").eq("id", sid).maybeSingle();
  if (!s) return json({ message: "Session not found" }, 404);
  const token = await makeToken(s.secret, s.id, Math.floor(Date.now() / 1000 / SLOT_SECONDS));
  return json({ sid: s.id, token, endTs: s.end_ts });
}

async function exportRows(url: URL): Promise<Response> {
  const day = url.searchParams.get("date") || istDay();
  const { data, error } = await db.from("attendance").select("*").eq("day", day).order("marked_at");
  if (error) throw error;
  return json({ day, rows: data });
}

// --- router ---
Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  const url = new URL(req.url);
  const route = url.pathname.split("/").filter(Boolean).pop();
  try {
    if (route === "mark" && req.method === "POST") return await mark(req);
    if (!isAdmin(req)) return json({ message: "Admin login required" }, 401);
    if (route === "ping") return json({ ok: true });
    if (route === "start" && req.method === "POST") return await start(req);
    if (route === "qr") return await qr(url);
    if (route === "export") return await exportRows(url);
    return json({ message: "Not found" }, 404);
  } catch (e) {
    console.error(e);
    return json({ message: "Server error" }, 500);
  }
});
