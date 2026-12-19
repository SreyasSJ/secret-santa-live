import crypto from "crypto";

const SB_URL = process.env.SUPABASE_URL;
const SB_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY;

const sb = (path, init = {}) =>
  fetch(`${SB_URL}/rest/v1/${path}`, {
    ...init,
    headers: {
      apikey: SB_KEY,
      Authorization: `Bearer ${SB_KEY}`,
      "Content-Type": "application/json",
      Prefer: "return=representation",
      ...(init.headers || {}),
    },
  });

const hash = (val) => {
  const salt = crypto.randomBytes(8).toString("hex");
  return `${salt}:${crypto.scryptSync(val, salt, 32).toString("hex")}`;
};

const verify = (val, stored) => {
  const [salt, hex] = (stored || "").split(":");
  if (!salt || !hex) return false;
  const a = crypto.scryptSync(val, salt, 32);
  const b = Buffer.from(hex, "hex");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
};

const code6 = () =>
  Array.from({ length: 6 }, () => "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"[crypto.randomInt(32)]).join("");

function solve(people, rules) {
  const ids = people.map((p) => p.id);
  const forced = {};
  const banned = {};
  for (const r of rules) {
    if (r.kind === "force") forced[r.giver_id] = r.target_id;
    if (r.kind === "ban") (banned[r.giver_id] ||= new Set()).add(r.target_id);
  }
  const shuffle = (arr) => {
    const a = arr.slice();
    for (let i = a.length - 1; i > 0; i--) {
      const j = crypto.randomInt(i + 1);
      [a[i], a[j]] = [a[j], a[i]];
    }
    return a;
  };
  const opts = {};
  for (const g of ids) {
    opts[g] = forced[g] && forced[g] !== g && ids.includes(forced[g])
      ? [forced[g]]
      : ids.filter((t) => t !== g && !banned[g]?.has(t));
  }
  const order = shuffle(ids).sort((a, b) => opts[a].length - opts[b].length);
  const used = new Set(), res = {};
  const dfs = (i) => {
    if (i === order.length) return true;
    const g = order[i];
    for (const t of shuffle(opts[g])) {
      if (used.has(t)) continue;
      used.add(t); res[g] = t;
      if (dfs(i + 1)) return true;
      used.delete(t); delete res[g];
    }
    return false;
  };
  return dfs(0) ? res : null;
}

async function isHost(code, token) {
  if (!token) return false;
  const r = await sb(`rooms?code=eq.${encodeURIComponent(code)}&select=host_token_hash`);
  const [room] = await r.json();
  return !!(room && verify(token, room.host_token_hash));
}

export default async function handler(req, res) {
  const url = new URL(req.url, "http://x");
  const parts = url.pathname.replace(/^\/api\/?/, "").split("/").filter(Boolean);
  const body = typeof req.body === "string" ? JSON.parse(req.body || "{}") : (req.body || {});

  // POST /api/rooms -> create room + host key
  if (parts[0] === "rooms" && parts.length === 1 && req.method === "POST") {
    const code = code6();
    const hostToken = crypto.randomBytes(18).toString("hex");
    await sb("rooms", { method: "POST", body: JSON.stringify({ code, host_token_hash: hash(hostToken) }) });
    return res.status(201).json({ code, hostToken, status: "lobby" });
  }

  const code = (parts[1] || "").toUpperCase();
  const action = parts[2];

  // GET /api/rooms/:code -> safe lobby/status info only
  if (parts[0] === "rooms" && parts.length === 2 && req.method === "GET") {
  const r = await sb(`rooms?code=eq.${code}&select=code,status`);
  const rData = await r.json().catch(() => null);
  if (!r.ok || !Array.isArray(rData)) {
    return res.status(r.ok ? 500 : r.status).json({ error: rData?.message || rData?.error || "Supabase rooms error" });
  }
  const room = rData[0];
  if (!room) return res.status(404).json({ error: "Room not found" });

  const pRes = await sb(`participants?room_code=eq.${code}&select=id,name,sealed`);
  const pData = await pRes.json().catch(() => null);
  if (!pRes.ok || !Array.isArray(pData)) {
    return res.status(pRes.ok ? 500 : pRes.status).json({ error: pData?.message || pData?.error || "Supabase participants error" });
  }
  return res.json({ room, participants: pData });
 }

  // POST /api/rooms/:code/join -> add name + passkey
  if (parts[0] === "rooms" && action === "join" && req.method === "POST") {
    const name = String(body.name || "").trim();
    const passkey = String(body.passkey || "");
    if (!name || !/^\d{4}$/.test(passkey)) return res.status(400).json({ error: "Name + 4-digit passkey required" });
    const r = await sb(`rooms?code=eq.${code}&select=status`);
    const [room] = await r.json();
    if (!room || room.status !== "lobby") return res.status(409).json({ error: "Room closed or missing" });
    const ins = await sb("participants", {
      method: "POST",
      body: JSON.stringify({ room_code: code, name, passkey_hash: hash(passkey) }),
    });
    if (!ins.ok) return res.status(409).json({ error: "Name already taken" });
    const [p] = await ins.json();
    return res.status(201).json({ id: p.id, name: p.name });
  }

  // HOST ONLY: GET / PUT /api/rooms/:code/rig
  if (parts[0] === "rooms" && action === "rig") {
    const hostToken = req.headers["x-host-token"];
    if (!(await isHost(code, hostToken))) return res.status(403).json({ error: "Host only" });
    if (req.method === "GET") {
      const r = await sb(`rig_rules?room_code=eq.${code}&select=giver_id,target_id,kind`);
      return res.json({ rules: await r.json() });
    }
    if (req.method === "PUT") {
      const rules = Array.isArray(body.rules) ? body.rules : [];
      const pRes = await sb(`participants?room_code=eq.${code}&select=id`);
      const people = await pRes.json();
      if (!solve(people, rules)) return res.status(400).json({ error: "Rules cannot all match" });
      await sb(`rig_rules?room_code=eq.${code}`, { method: "DELETE" });
      if (rules.length) {
        await sb("rig_rules", {
          method: "POST",
          body: JSON.stringify(rules.map((x) => ({ ...x, room_code: code }))),
        });
      }
      return res.json({ ok: true });
    }
  }

  // HOST ONLY: POST /api/rooms/:code/draw
  if (parts[0] === "rooms" && action === "draw" && req.method === "POST") {
    const hostToken = req.headers["x-host-token"];
    if (!(await isHost(code, hostToken))) return res.status(403).json({ error: "Host only" });
    const pRes = await sb(`participants?room_code=eq.${code}&select=id,name`);
    const people = await pRes.json();
    if (people.length < 3) return res.status(400).json({ error: "Need at least 3 people" });
    const rRes = await sb(`rig_rules?room_code=eq.${code}&select=giver_id,target_id,kind`);
    const rules = await rRes.json();
    const map = solve(people, rules);
    if (!map) return res.status(400).json({ error: "Impossible rig rules" });
    for (const [giverId, targetId] of Object.entries(map)) {
      await sb(`participants?id=eq.${giverId}`, { method: "PATCH", body: JSON.stringify({ assigned_to: targetId }) });
    }
    await sb(`rooms?code=eq.${code}`, { method: "PATCH", body: JSON.stringify({ status: "drawn" }) });
    return res.json({ status: "drawn" });
  }

  // POST /api/rooms/:code/reveal -> passkey check + return target name
  if (parts[0] === "rooms" && action === "reveal" && req.method === "POST") {
    const pRes = await sb(`participants?room_code=eq.${code}&id=eq.${body.participantId}&select=*`);
    const [p] = await pRes.json();
    if (!p) return res.status(404).json({ error: "Not found" });
    if (p.sealed) return res.status(423).json({ error: "Sealed" });
    if (!verify(String(body.passkey || ""), p.passkey_hash)) {
      const attempts = p.attempts + 1;
      await sb(`participants?id=eq.${p.id}`, {
        method: "PATCH",
        body: JSON.stringify({ attempts, sealed: attempts >= 3 }),
      });
      return res.status(401).json({ error: attempts >= 3 ? "Sealed after 3 tries" : "Wrong passkey" });
    }
    const tRes = await sb(`participants?id=eq.${p.assigned_to}&select=name`);
    const [target] = await tRes.json();
    return res.json({ targetName: target?.name || "" });
  }

  // POST /api/rooms/:code/seal -> seal after viewing
  if (parts[0] === "rooms" && action === "seal" && req.method === "POST") {
    const pRes = await sb(`participants?room_code=eq.${code}&id=eq.${body.participantId}&select=id,passkey_hash`);
    const [p] = await pRes.json();
    if (!p || !verify(String(body.passkey || ""), p.passkey_hash)) return res.status(401).json({ error: "Nope" });
    await sb(`participants?id=eq.${p.id}`, { method: "PATCH", body: JSON.stringify({ sealed: true }) });
    return res.json({ sealed: true });
  }

  return res.status(404).json({ error: "Not found" });
}
