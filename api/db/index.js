// Majlis Al Sighar data API. Stores documents in Azure Table Storage.
// Path rules mirror the site: "<collection>/<id>".
//   - anyone may read/write their own doc: <collection>/<their device id>
//   - only the owner (Static Web Apps role "owner") may list a collection or touch other docs
//   - "public/*" docs are readable by everyone, writable by the owner
const { TableClient } = require("@azure/data-tables");

const OPEN = ["proofreaders","reviews","orders","schools","creators","penpals","founders","analytics"];
const CHUNK = 30000;           // characters per table property (limit is 32K UTF-16 chars)
const MAX_CHUNKS = 15;         // 15 x 30K chars x 2 bytes = about 900 KB, under the 1 MB entity limit
let table;

function client() {
  if (!table) table = TableClient.fromConnectionString(process.env.STORAGE_CONNECTION, process.env.TABLE_NAME || "majlis");
  return table;
}
function principal(req) {
  try { return JSON.parse(Buffer.from(req.headers["x-ms-client-principal"] || "", "base64").toString("utf8")); }
  catch (e) { return null; }
}
const isOwner = req => !!(principal(req)?.userRoles || []).includes("owner");
const deviceOf = req => String(req.headers["x-hk-device"] || "").replace(/[^a-zA-Z0-9-]/g, "").slice(0, 64);

// visitor's country, from the internet connection. Looked up here in a small built-in list (IP2Location LITE); the address itself is never saved or sent anywhere
let ipc; // undefined: not loaded yet, null: not available
function countryOf(req) {
  try {
    if (ipc === undefined) { try { ipc = require("ip3country"); ipc.init(); } catch (e) { ipc = null; } }
    const m = /^(?:::ffff:)?(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?$/i.exec(String(req.headers["x-forwarded-for"] || "").split(",")[0].trim());
    const c = ipc && m ? ipc.lookupStr(m[1]) : null;
    return /^[A-Z]{2}$/.test(c || "") ? c : "";
  } catch (e) { return ""; }
}
function split(path) {
  const m = /^([a-z]+)\/([a-zA-Z0-9-]{1,64})$/.exec(String(path || ""));
  return m ? { coll: m[1], id: m[2] } : null;
}
function canRead(req, p)  { return isOwner(req) || p.coll === "public" || (OPEN.includes(p.coll) && p.id === deviceOf(req)); }
function canWrite(req, p) { return isOwner(req) || (OPEN.includes(p.coll) && p.id === deviceOf(req) && p.id.length >= 16); }

function toEntity(coll, id, data) {
  const json = JSON.stringify(data || {});
  if (json.length > CHUNK * MAX_CHUNKS) throw Object.assign(new Error("too big"), { status: 413 });
  const e = { partitionKey: coll, rowKey: id, n: Math.ceil(json.length / CHUNK) || 1, at: Date.now() };
  for (let i = 0; i < e.n; i++) e["d" + i] = json.slice(i * CHUNK, (i + 1) * CHUNK);
  return e;
}
function fromEntity(e) {
  let s = ""; for (let i = 0; i < (e.n || 0); i++) s += e["d" + i] || "";
  try { return JSON.parse(s || "{}"); } catch (x) { return {}; }
}
async function readDoc(coll, id) {
  try { return fromEntity(await client().getEntity(coll, id)); }
  catch (e) { if (e.statusCode === 404) return null; throw e; }
}

async function voteCounts(id) {
  const n = {}; for await (const e of client().listEntities({ queryOptions: { filter: `PartitionKey eq 'chvotes' and RowKey ge '${id}_' and RowKey lt '${id}~'` } })) { const r = fromEntity(e).rid; n[r] = (n[r] || 0) + 1; }
  return n;
}
let tableReady = null;
function ensureTable() {
  if (!tableReady) tableReady = client().createTable().catch(e => { if (e.statusCode === 409) return; tableReady = null; throw e; });
  return tableReady;
}
module.exports = async function (context, req) {
  const send = (status, body) => { context.res = { status, headers: { "content-type": "application/json", "cache-control": "no-store" }, body }; };
  try {
    if (!process.env.STORAGE_CONNECTION) return send(503, { error: "storage not configured" });
    await ensureTable();
    const op = context.bindingData.op;
    if (op === "whoami") { const r = principal(req)?.userRoles || []; return send(200, { owner: r.includes("owner"), viewer: r.includes("viewer"), name: principal(req)?.userDetails || "" }); }

    if (op === "doc" && req.method === "GET") {
      const p = split(req.query.path); if (!p) return send(400, { error: "bad path" });
      if (!canRead(req, p)) return send(403, { error: "forbidden" });
      const data = await readDoc(p.coll, p.id);
      return send(200, { exists: data !== null, data: data || {} });
    }
    if (op === "doc" && (req.method === "PUT" || req.method === "POST")) {
      const b = req.body || {}; const p = split(b.path); if (!p) return send(400, { error: "bad path" });
      if (!canWrite(req, p)) return send(403, { error: "forbidden" });
      let data = b.data || {};
      if (b.merge) data = Object.assign({}, (await readDoc(p.coll, p.id)) || {}, data);
      if (p.coll === "analytics" && data && typeof data === "object") { const c = countryOf(req); if (c) data.cc = c; else delete data.cc; }
      await client().upsertEntity(toEntity(p.coll, p.id, data), "Replace");
      return send(200, { ok: true });
    }
    if (op === "list" && req.method === "GET") {
      if (!isOwner(req)) return send(403, { error: "forbidden" });
      const coll = String(req.query.name || ""); if (!/^[a-z]+$/.test(coll)) return send(400, { error: "bad name" });
      const out = [];
      for await (const e of client().listEntities({ queryOptions: { filter: `PartitionKey eq '${coll}'` } })) out.push({ id: e.rowKey, data: fromEntity(e) });
      return send(200, { docs: out });
    }
    // video plays: one record per video per device (no names): times played, times finished
    if (op === "vplay" && req.method === "POST") {
      const dev = deviceOf(req); if (dev.length < 16) return send(400, { error: "no device" });
      const b = req.body || {}; const vid = String(b.id || ""); if (!/^[a-zA-Z0-9]{1,24}$/.test(vid)) return send(400, { error: "bad id" });
      const key = vid + "_" + dev, d = (await readDoc("plays", key)) || { vid, n: 0, done: 0, first: Date.now() };
      d.t = String(b.t || "").replace(/[<>]/g, "").slice(0, 100); d.last = Date.now();
      if (b.ev === "done") d.done = Math.min(d.done + 1, d.n); else d.n = Math.min(d.n + 1, 1000);
      await client().upsertEntity(toEntity("plays", key, d), "Replace");
      return send(200, { ok: true });
    }
    // friends' drawing challenges: an 11+ child (with one-time parent permission) shares a link;
    // friends draw without an account and send a first name + picture; only the creator's device can see entries.
    if (op === "chnew" && req.method === "POST") {
      const dev = deviceOf(req); if (dev.length < 16) return send(400, { error: "no device" });
      const b = req.body || {}; const task = String(b.task || "").slice(0, 120).trim(); if (!task) return send(400, { error: "no task" });
      const id = require("crypto").randomBytes(6).toString("hex");
      await client().upsertEntity(toEntity("challenges", id, { by: dev, task, kid: String(b.kid || "").slice(0, 20), at: Date.now() }), "Replace");
      return send(200, { id });
    }
    if (op === "chget" && req.method === "GET") {
      const id = String(req.query.id || ""); if (!/^[a-f0-9]{12}$/.test(id)) return send(400, { error: "bad id" });
      const c = await readDoc("challenges", id); if (!c) return send(404, { error: "not found" });
      return send(200, { task: c.task, kid: c.kid, at: c.at });
    }
    if (op === "chsubmit" && req.method === "POST") {
      const b = req.body || {}; const id = String(b.id || ""); if (!/^[a-f0-9]{12}$/.test(id)) return send(400, { error: "bad id" });
      const c = await readDoc("challenges", id); if (!c) return send(404, { error: "not found" });
      if (c.closed) return send(409, { error: "closed" });
      const name = String(b.name || "").replace(/[<>]/g, "").slice(0, 20).trim(); const img = String(b.img || "");
      if (!name || !/^data:image\/jpeg;base64,/.test(img) || img.length > 400000) return send(400, { error: "bad entry" });
      let n = 0; for await (const e of client().listEntities({ queryOptions: { filter: `PartitionKey eq 'chentries' and RowKey ge '${id}_' and RowKey lt '${id}~'` } })) { n++; if (n >= 60) return send(429, { error: "full" }); }
      const rid = id + "_" + require("crypto").randomBytes(4).toString("hex");
      await client().upsertEntity(toEntity("chentries", rid, { name, img, at: Date.now() }), "Replace");
      return send(200, { ok: true });
    }
    if (op === "chentries" && req.method === "GET") {
      const id = String(req.query.id || ""); if (!/^[a-f0-9]{12}$/.test(id)) return send(400, { error: "bad id" });
      const c = await readDoc("challenges", id); if (!c) return send(404, { error: "not found" });
      if (!isOwner(req) && c.by !== deviceOf(req)) return send(403, { error: "forbidden" });
      const out = []; for await (const e of client().listEntities({ queryOptions: { filter: `PartitionKey eq 'chentries' and RowKey ge '${id}_' and RowKey lt '${id}~'` } })) out.push({ rid: e.rowKey, ...fromEntity(e) });
      const counts = c.closed ? await voteCounts(id) : {};
      return send(200, { task: c.task, closed: !!c.closed, fin: c.fin || [], counts, entries: out.sort((a, b) => b.at - a.at) });
    }
    // challenge voting: the creator picks the finalists and shares one vote link; one vote per device (can change it)
    if (op === "chclose" && req.method === "POST") {
      const b = req.body || {}; const id = String(b.id || ""); if (!/^[a-f0-9]{12}$/.test(id)) return send(400, { error: "bad id" });
      const c = await readDoc("challenges", id); if (!c) return send(404, { error: "not found" });
      if (!isOwner(req) && c.by !== deviceOf(req)) return send(403, { error: "forbidden" });
      const fin = (Array.isArray(b.fin) ? b.fin : []).map(String).filter(r => r.startsWith(id + "_")).slice(0, 30);
      if (fin.length < 2) return send(400, { error: "pick two" });
      c.closed = true; c.fin = fin; c.closedAt = Date.now();
      await client().upsertEntity(toEntity("challenges", id, c), "Replace");
      return send(200, { ok: true });
    }
    if (op === "chballot" && req.method === "GET") {
      const id = String(req.query.id || ""); if (!/^[a-f0-9]{12}$/.test(id)) return send(400, { error: "bad id" });
      const c = await readDoc("challenges", id); if (!c || !c.closed) return send(404, { error: "not open" });
      const out = []; for (const rid of c.fin || []) { const e = await readDoc("chentries", rid); if (e) out.push({ rid, name: e.name, img: e.img }); }
      const dev = deviceOf(req); let mine = null;
      if (dev.length >= 16) { const v = await readDoc("chvotes", id + "_" + dev); if (v) mine = v.rid; }
      return send(200, { task: c.task, kid: c.kid, entries: out, counts: await voteCounts(id), mine });
    }
    if (op === "chvote" && req.method === "POST") {
      const b = req.body || {}; const id = String(b.id || ""); const rid = String(b.rid || "");
      if (!/^[a-f0-9]{12}$/.test(id)) return send(400, { error: "bad id" });
      const dev = deviceOf(req); if (dev.length < 16) return send(400, { error: "no device" });
      const c = await readDoc("challenges", id); if (!c || !c.closed) return send(404, { error: "not open" });
      if (!(c.fin || []).includes(rid)) return send(400, { error: "bad choice" });
      await client().upsertEntity(toEntity("chvotes", id + "_" + dev, { rid, at: Date.now() }), "Replace");
      return send(200, { ok: true, counts: await voteCounts(id), mine: rid });
    }
    // chain stories: one shared link; each friend adds the next line to what they see.
    // If someone added a line first, the save is refused with the latest story (409) so they continue from it.
    if (op === "chainnew" && req.method === "POST") {
      const dev = deviceOf(req); if (dev.length < 16) return send(400, { error: "no device" });
      const b = req.body || {}; const opening = String(b.opening || "").replace(/[<>]/g, "").slice(0, 300).trim(); if (!opening) return send(400, { error: "no opening" });
      const id = require("crypto").randomBytes(6).toString("hex");
      const n = Math.max(2, Math.min(20, parseInt(b.n, 10) || 5)), R = Math.max(1, Math.min(3, parseInt(b.rounds, 10) || 1));
      await client().upsertEntity(toEntity("chains", id, { by: dev, opening, kid: String(b.kid || "").slice(0, 20), n, R, round: 1, start: 0, lines: [], devs: [], v: 0, at: Date.now() }), "Replace");
      return send(200, { id });
    }
    const chainView = (c, req) => { const n = c.n || 10, lines = c.lines || [], inRound = lines.length - (c.start || 0), R = c.R || 1, round = c.round || 1, roundDone = inRound >= n;
      return { opening: c.opening, kid: c.kid, lines, v: c.v || 0, n, R, round, inRound, roundDone, done: roundDone && round >= R, mine: (c.devs || []).includes(deviceOf(req)), owner: c.by === deviceOf(req) }; };
    if (op === "chainget" && req.method === "GET") {
      const id = String(req.query.id || ""); if (!/^[a-f0-9]{12}$/.test(id)) return send(400, { error: "bad id" });
      const c = await readDoc("chains", id); if (!c) return send(404, { error: "not found" });
      return send(200, chainView(c, req));
    }
    if ((op === "chainadd" || op === "chainnext") && req.method === "POST") {
      const b = req.body || {}; const id = String(b.id || ""); if (!/^[a-f0-9]{12}$/.test(id)) return send(400, { error: "bad id" });
      let ent; try { ent = await client().getEntity("chains", id); } catch (e) { if (e.statusCode === 404) return send(404, { error: "not found" }); throw e; }
      const c = fromEntity(ent); const view = chainView(c, req); const dev = deviceOf(req);
      if (op === "chainnext") {
        if (c.by !== dev && !isOwner(req)) return send(403, { error: "forbidden" });
        if (!view.roundDone || view.round >= view.R) return send(400, { error: "not ready" });
        c.round = view.round + 1; c.start = (c.lines || []).length; c.devs = []; c.v = (c.v || 0) + 1;
      } else {
        const name = String(b.name || "").replace(/[<>]/g, "").slice(0, 20).trim(), text = String(b.text || "").replace(/[<>]/g, "").slice(0, 300).trim();
        if (!name || !text) return send(400, { error: "bad entry" });
        if (b.r && +b.r !== view.round) return send(410, { error: "round", ...view });
        if (view.roundDone) return send(429, { error: view.done ? "done" : "round done", ...view });
        if (dev && (c.devs || []).includes(dev)) return send(403, { error: "already" });
        if (+b.v !== view.v) return send(409, { error: "updated", ...view });
        c.lines = [...(c.lines || []), { name, text, at: Date.now(), r: view.round }]; c.devs = [...(c.devs || []), dev || "x"]; c.v = view.v + 1;
      }
      const next = toEntity("chains", id, c);
      try { if (ent.etag && client().updateEntity) await client().updateEntity(next, "Replace", { etag: ent.etag }); else await client().upsertEntity(next, "Replace"); }
      catch (e) { if (e.statusCode === 412) return send(409, { error: "updated", ...chainView(fromEntity(await client().getEntity("chains", id)), req) }); throw e; }
      return send(200, chainView(c, req));
    }

    // ---- family / teen accounts: stored with us (Table Storage), so they work on any device ----
    const C = require("crypto");
    const sha = x => C.createHash("sha256").update(String(x)).digest("hex");
    const slow = (ph, salt) => new Promise((ok, no) => C.scrypt(String(ph), salt, 32, (e, k) => e ? no(e) : ok(k.toString("hex"))));
    const tokenOf = async req => { const t = String(req.headers["x-hk-token"] || ""); if (!/^[a-f0-9]{64}$/.test(t)) return null;
      const d = await readDoc("tokens", sha(t)); if (!d || d.exp < Date.now()) return null; return d.acc; };
    const newToken = async acc => { const t = C.randomBytes(32).toString("hex"); await client().upsertEntity(toEntity("tokens", sha(t), { acc, exp: Date.now() + 1000 * 60 * 60 * 24 * 60 }), "Replace"); return t; };
    if (op === "acsignup" && req.method === "POST") {
      const b = req.body || {}; const email = String(b.email || "").trim().toLowerCase(), user = String(b.user || "").trim().toLowerCase(), ph = String(b.ph || "");
      if (!/^[^@\s]{1,64}@[^@\s]{1,190}\.[a-z]{2,}$/.test(email)) return send(400, { error: "bad email" });
      if (!/^[a-f0-9]{64}$/.test(ph)) return send(400, { error: "bad password" });
      if (user && !/^[a-z0-9._-]{3,30}$/.test(user)) return send(400, { error: "bad username" });
      const kind = ["parent", "teen", "writer", "school"].includes(b.kind) ? b.kind : "parent";
      if (kind === "teen" && !(+b.age >= 13)) return send(400, { error: "teen accounts are 13+" });
      const id = sha("e:" + email); if (await readDoc("accounts", id)) return send(409, { error: "email taken" });
      if (user && await readDoc("unames", sha("u:" + user))) return send(409, { error: "username taken" });
      const salt = C.randomBytes(16).toString("hex");
      await client().upsertEntity(toEntity("accounts", id, { email, user, kind, plan: String(b.plan || "").slice(0, 20), salt, h: await slow(ph, salt), at: Date.now() }), "Replace");
      if (user) await client().upsertEntity(toEntity("unames", sha("u:" + user), { id }), "Replace");
      return send(200, { token: await newToken(id), email, user, kind });
    }
    if (op === "aclogin" && req.method === "POST") {
      const b = req.body || {}; const who = String(b.id || "").trim().toLowerCase(), ph = String(b.ph || "");
      let id = who.includes("@") ? sha("e:" + who) : (await readDoc("unames", sha("u:" + who)) || {}).id;
      const a = id && await readDoc("accounts", id);
      if (!a || !/^[a-f0-9]{64}$/.test(ph) || (await slow(ph, a.salt)) !== a.h) return send(401, { error: "wrong login" });
      return send(200, { token: await newToken(id), email: a.email, user: a.user, kind: a.kind, plan: a.plan });
    }
    if (op === "acme" && req.method === "GET") {
      const id = await tokenOf(req); if (!id) return send(401, { error: "signed out" });
      const a = await readDoc("accounts", id) || {}; return send(200, { email: a.email, user: a.user, kind: a.kind, plan: a.plan });
    }
    if (op === "acput" && req.method === "POST") {
      const id = await tokenOf(req); if (!id) return send(401, { error: "signed out" });
      const b = req.body || {}; const key = String(b.key || ""); if (!/^[a-z0-9-]{1,48}$/.test(key)) return send(400, { error: "bad key" });
      await client().upsertEntity(toEntity("udata", id.slice(0, 40) + "_" + key, { v: b.data, at: Date.now() }), "Replace");
      return send(200, { ok: true });
    }
    if (op === "acget" && req.method === "GET") {
      const id = await tokenOf(req); if (!id) return send(401, { error: "signed out" });
      const key = String(req.query.key || ""); if (!/^[a-z0-9-]{1,48}$/.test(key)) return send(400, { error: "bad key" });
      const d = await readDoc("udata", id.slice(0, 40) + "_" + key); return send(200, { exists: !!d, data: d ? d.v : null });
    }
    if (op === "acout" && req.method === "POST") {
      const t = String(req.headers["x-hk-token"] || ""); if (/^[a-f0-9]{64}$/.test(t)) { try { await client().deleteEntity("tokens", sha(t)); } catch (e) {} }
      return send(200, { ok: true });
    }

    // ---- friends: families/teens connect by email; kids send only fixed phrases and their own drawings ----
    const FR_PHRASES = ["السلام عليكم","وعليكم السلام","صباح الخير","صباح النور","مساء الخير","شلونك؟","الحمد لله، بخير","مشكور","العفو","تصبح على خير","وانت من أهل الخير","عساك على القوة","الله يقويك","مبروك","الله يبارك فيك","اشتقت لك","شوف رسمتي!","رسمتك حلوة","يلا نلعب","عيدك مبارك","رمضان كريم"];
    const me40 = id => id.slice(0, 40);
    if (op === "frreq" && req.method === "POST") {
      const id = await tokenOf(req); if (!id) return send(401, { error: "signed out" });
      const b = req.body || {}; const email = String(b.email || "").trim().toLowerCase();
      const to = sha("e:" + email); if (to === id) return send(400, { error: "self" });
      if (!await readDoc("accounts", to)) return send(404, { error: "no account" });
      const a = await readDoc("accounts", id) || {};
      const kid = String(b.kid || "").slice(0, 20), name = String(b.name || "").slice(0, 20);
      await client().upsertEntity(toEntity("frreq", me40(to) + "_" + C.randomBytes(6).toString("hex"), { from: id, fromKind: a.kind, kid, name, at: Date.now() }), "Replace");
      return send(200, { ok: true });
    }
    if (op === "frlist" && req.method === "GET") {
      const id = await tokenOf(req); if (!id) return send(401, { error: "signed out" });
      const pre = me40(id) + "_"; const reqs = [], fr = [];
      for await (const e of client().listEntities({ queryOptions: { filter: `PartitionKey eq 'frreq' and RowKey ge '${pre}' and RowKey lt '${me40(id)}~'` } })) { const d = fromEntity(e); reqs.push({ rid: e.rowKey, kid: d.kid, name: d.name, at: d.at }); }
      for await (const e of client().listEntities({ queryOptions: { filter: `PartitionKey eq 'friends' and RowKey ge '${pre}' and RowKey lt '${me40(id)}~'` } })) { const d = fromEntity(e); fr.push({ fid: e.rowKey, myKid: d.myKid, name: d.otherName, at: d.at }); }
      return send(200, { requests: reqs, friends: fr, phrases: FR_PHRASES });
    }
    if (op === "fracc" && req.method === "POST") {
      const id = await tokenOf(req); if (!id) return send(401, { error: "signed out" });
      const b = req.body || {}; const rid = String(b.rid || ""); if (!rid.startsWith(me40(id) + "_")) return send(403, { error: "not yours" });
      const r = await readDoc("frreq", rid); if (!r) return send(404, { error: "gone" });
      const myKid = String(b.kid || "").slice(0, 20), myName = String(b.myName || myKid).slice(0, 20);
      const tag = C.randomBytes(5).toString("hex");
      await client().upsertEntity(toEntity("friends", me40(id) + "_" + tag, { other: r.from, otherTag: tag, myKid, otherKid: r.kid, otherName: r.name || r.kid || "صديق", at: Date.now() }), "Replace");
      await client().upsertEntity(toEntity("friends", me40(r.from) + "_" + tag, { other: id, otherTag: tag, myKid: r.kid, otherKid: myKid, otherName: myName || "صديق", at: Date.now() }), "Replace");
      try { await client().deleteEntity("frreq", rid); } catch (e) {}
      return send(200, { ok: true });
    }
    if (op === "frno" && req.method === "POST") {
      const id = await tokenOf(req); if (!id) return send(401, { error: "signed out" });
      const rid = String((req.body || {}).rid || ""); const fid = String((req.body || {}).fid || "");
      if (rid.startsWith(me40(id) + "_")) { try { await client().deleteEntity("frreq", rid); } catch (e) {} }
      if (fid.startsWith(me40(id) + "_")) { const f = await readDoc("friends", fid); try { await client().deleteEntity("friends", fid); } catch (e) {} if (f) { try { await client().deleteEntity("friends", me40(f.other) + "_" + f.otherTag); } catch (e) {} } }
      return send(200, { ok: true });
    }
    if (op === "frsend" && req.method === "POST") {
      const id = await tokenOf(req); if (!id) return send(401, { error: "signed out" });
      const b = req.body || {}; const fid = String(b.fid || ""); if (!fid.startsWith(me40(id) + "_")) return send(403, { error: "not a friend" });
      const f = await readDoc("friends", fid); if (!f) return send(404, { error: "not a friend" });
      let msg = { from: f.myKid || "", to: f.otherKid || "", at: Date.now() };
      if (b.type === "phrase") { const i = +b.i; if (!(i >= 0 && i < FR_PHRASES.length)) return send(400, { error: "bad phrase" }); msg.text = FR_PHRASES[i]; }
      else if (b.type === "drawing") { const img = String(b.img || ""); if (!/^data:image\/(png|jpeg);base64,/.test(img) || img.length > 420000) return send(400, { error: "bad drawing" }); msg.img = img; }
      else return send(400, { error: "bad type" });
      await client().upsertEntity(toEntity("inbox", me40(f.other) + "_" + Date.now() + "_" + C.randomBytes(3).toString("hex"), msg), "Replace");
      return send(200, { ok: true });
    }
    if (op === "frinbox" && req.method === "GET") {
      const id = await tokenOf(req); if (!id) return send(401, { error: "signed out" });
      const out = []; for await (const e of client().listEntities({ queryOptions: { filter: `PartitionKey eq 'inbox' and RowKey ge '${me40(id)}_' and RowKey lt '${me40(id)}~'` } })) out.push(fromEntity(e));
      return send(200, { messages: out.sort((a, b) => b.at - a.at).slice(0, 60) });
    }
    return send(404, { error: "unknown" });
  } catch (e) {
    context.log.error(e);
    return send(e.status || 500, { error: e.status ? e.message : "server error", code: String(e.code || e.statusCode || "").slice(0, 40) });
  }
};
