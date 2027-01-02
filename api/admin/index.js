// Majlis Al Sighar admin API (/api/admin/{op}).
// Login is checked here against app settings (never in code):
//   ADMIN_USER, ADMIN_PASSWORD_HASH ("scrypt$<salt hex>$<hash hex>") or ADMIN_PASSWORD, ADMIN_SECRET (HMAC key for sessions)
// Data lives in the same Azure Table as /api/db (STORAGE_CONNECTION, TABLE_NAME).
// Files go to Azure Blob Storage (AZURE_STORAGE_CONNECTION_STRING, or STORAGE_CONNECTION if not set), container MEDIA_CONTAINER (default "media").
const C = require("crypto");
const { TableClient } = require("@azure/data-tables");

const CHUNK = 30000, MAX_CHUNKS = 15;
let table;
const client = () => table || (table = TableClient.fromConnectionString(process.env.STORAGE_CONNECTION, process.env.TABLE_NAME || "majlis"));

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
async function listColl(coll, max = 2000) {
  const out = [];
  for await (const e of client().listEntities({ queryOptions: { filter: `PartitionKey eq '${coll}'` } })) { out.push({ id: e.rowKey, at: e.at, data: fromEntity(e) }); if (out.length >= max) break; }
  return out;
}

// ---- collections the admin may see / change ----
// Never shown: tokens (login sessions), unames (username index).
const HIDDEN = ["tokens", "unames", "mcpkeys"];
// Read-only (people's private data): accounts, udata, friends, frreq, inbox, chvotes.
const READONLY = ["plays", "accounts", "udata", "friends", "frreq", "inbox", "chvotes"];
const KNOWN = ["public", "proofreaders", "reviews", "orders", "schools", "creators", "penpals", "founders", "analytics", "plays",
  "challenges", "chentries", "chains", "media", "accounts", "udata", "friends", "frreq", "inbox", "chvotes"];
const okColl = c => /^[a-z]{2,20}$/.test(c) && !HIDDEN.includes(c);
const okId = id => /^[a-zA-Z0-9_-]{1,100}$/.test(id);
const clean = (coll, d) => { if (coll === "accounts" && d) { const { salt, h, ...rest } = d; return rest; } return d; };

// ---- admin login ----
const b64u = b => Buffer.from(b).toString("base64").replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
const secret = () => process.env.ADMIN_SECRET || "";
function sign(payload) { const p = b64u(JSON.stringify(payload)); return p + "." + b64u(C.createHmac("sha256", secret()).update(p).digest()); }
function verify(tok) {
  const [p, s] = String(tok || "").split(".");
  if (!p || !s || !secret()) return null;
  const want = b64u(C.createHmac("sha256", secret()).update(p).digest());
  if (want.length !== s.length || !C.timingSafeEqual(Buffer.from(want), Buffer.from(s))) return null;
  try { const d = JSON.parse(Buffer.from(p.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString()); return d.exp > Date.now() ? d : null; } catch (e) { return null; }
}
const scrypt = (pw, salt) => new Promise((ok, no) => C.scrypt(String(pw), Buffer.from(salt, "hex"), 32, (e, k) => e ? no(e) : ok(k)));
async function passOK(pw) {
  const H = process.env.ADMIN_PASSWORD_HASH || "";
  const m = /^scrypt\$([a-f0-9]{16,64})\$([a-f0-9]{64})$/.exec(H);
  if (m) { const k = await scrypt(pw, m[1]); return C.timingSafeEqual(k, Buffer.from(m[2], "hex")); }
  const P = process.env.ADMIN_PASSWORD || "";
  if (!P) return false;
  const a = C.createHash("sha256").update(String(pw)).digest(), b = C.createHash("sha256").update(P).digest();
  return C.timingSafeEqual(a, b);
}
const fails = new Map(); // per-instance brake on password guessing
function braked(ip) { const f = fails.get(ip); return f && f.n >= 8 && Date.now() - f.t < 15 * 60 * 1000; }
function failed(ip) { const f = fails.get(ip) || { n: 0, t: 0 }; f.n = Date.now() - f.t > 15 * 60 * 1000 ? 1 : f.n + 1; f.t = Date.now(); fails.set(ip, f); }

// ---- blob storage ----
function blobConn() { return process.env.AZURE_STORAGE_CONNECTION_STRING || process.env.STORAGE_CONNECTION || ""; }
function parseConn(s) { const o = {}; String(s).split(";").forEach(kv => { const i = kv.indexOf("="); if (i > 0) o[kv.slice(0, i)] = kv.slice(i + 1); }); return o; }
const CONTAINER = () => process.env.MEDIA_CONTAINER || "media";
function blobBits() {
  const B = require("@azure/storage-blob");
  const c = parseConn(blobConn());
  if (!c.AccountName || !c.AccountKey) throw Object.assign(new Error("storage key missing"), { status: 503 });
  const cred = new B.StorageSharedKeyCredential(c.AccountName, c.AccountKey);
  const base = c.BlobEndpoint ? c.BlobEndpoint.replace(/\/$/, "") : `${c.DefaultEndpointsProtocol || "https"}://${c.AccountName}.blob.${c.EndpointSuffix || "core.windows.net"}`;
  const svc = new B.BlobServiceClient(base, cred);
  return { B, cred, base, svc, cont: svc.getContainerClient(CONTAINER()) };
}
const FILE_TYPES = /^(image\/(jpeg|png|webp|gif)|video\/(mp4|webm|quicktime)|audio\/(mpeg|mp4|aac|wav|x-m4a)|application\/pdf)$/;
// label + group for the private library
const LABELS = ["final", "draft", "original", ""];
const libMeta = b => ({ label: LABELS.includes(b.label) ? b.label : "", group: String(b.group || "").replace(/[<>]/g, "").slice(0, 80) });
// signed link that opens a private file for a few hours (admin only)
function viewUrl(bits, name, dl) {
  const { B, cred, base } = bits;
  const q = B.generateBlobSASQueryParameters({ containerName: CONTAINER(), blobName: name, permissions: B.BlobSASPermissions.parse("r"), startsOn: new Date(Date.now() - 5 * 60 * 1000),
    expiresOn: new Date(Date.now() + 12 * 60 * 60 * 1000), protocol: B.SASProtocol.Https, contentDisposition: dl ? `attachment; filename="${safeName(dl)}"` : undefined }, cred).toString();
  return `${base}/${CONTAINER()}/${name.split("/").map(encodeURIComponent).join("/")}?${q}`;
}
const safeName = n => String(n || "file").normalize("NFKD").replace(/[^a-zA-Z0-9._-]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 80) || "file";

module.exports = async function (context, req) {
  const send = (status, body) => { context.res = { status, headers: { "content-type": "application/json", "cache-control": "no-store", "x-robots-tag": "noindex" }, body }; };
  try {
    const op = context.bindingData.op;
    const ip = String(req.headers["x-forwarded-for"] || req.headers["x-client-ip"] || "").split(",")[0].trim() || "?";

    if (op === "login" && req.method === "POST") {
      if (!secret() || !process.env.ADMIN_USER) return send(503, { error: "admin not set up" });
      if (braked(ip)) return send(429, { error: "too many tries" });
      const b = req.body || {};
      const u = String(b.user || "").trim().toLowerCase();
      const good = u === String(process.env.ADMIN_USER).trim().toLowerCase() && await passOK(String(b.pass || ""));
      if (!good) { failed(ip); await new Promise(r => setTimeout(r, 700)); return send(401, { error: "wrong login" }); }
      fails.delete(ip);
      return send(200, { token: sign({ u, exp: Date.now() + 1000 * 60 * 60 * 12 }), user: u });
    }

    // everything below needs a valid admin token
    const me = verify(req.headers["x-admin-token"]);
    if (!me) return send(401, { error: "signed out" });
    if (!process.env.STORAGE_CONNECTION) return send(503, { error: "storage not configured" });

    if (op === "me") return send(200, { user: me.u, exp: me.exp });

    if (op === "stats" && req.method === "GET") {
      const out = {};
      for (const c of KNOWN) { let n = 0; for await (const _ of client().listEntities({ queryOptions: { filter: `PartitionKey eq '${c}'`, select: ["RowKey"] } })) n++; out[c] = n; }
      return send(200, { counts: out });
    }

    // users: families, teens, writers, schools. Read-only, no password data.
    if (op === "users" && req.method === "GET") {
      const accs = await listColl("accounts", 5000);
      const fr = {}, rq = {};
      for (const f of await listColl("friends", 20000)) { const k = f.id.split("_")[0]; fr[k] = (fr[k] || 0) + 1; }
      for (const f of await listColl("frreq", 20000)) { const k = f.id.split("_")[0]; rq[k] = (rq[k] || 0) + 1; }
      const users = accs.map(a => ({ id: a.id, email: a.data.email, user: a.data.user || "", kind: a.data.kind, plan: a.data.plan || "", at: a.data.at || a.at,
        friends: fr[a.id.slice(0, 40)] || 0, requests: rq[a.id.slice(0, 40)] || 0 }));
      return send(200, { users: users.sort((x, y) => (y.at || 0) - (x.at || 0)) });
    }
    if (op === "user" && req.method === "GET") {
      const id = String(req.query.id || ""); if (!/^[a-f0-9]{64}$/.test(id)) return send(400, { error: "bad id" });
      const a = await readDoc("accounts", id); if (!a) return send(404, { error: "not found" });
      const pre = id.slice(0, 40) + "_", data = [], friends = [];
      for await (const e of client().listEntities({ queryOptions: { filter: `PartitionKey eq 'udata' and RowKey ge '${pre}' and RowKey lt '${id.slice(0, 40)}~'` } })) data.push({ key: e.rowKey.slice(pre.length), at: e.at, value: fromEntity(e).v });
      for await (const e of client().listEntities({ queryOptions: { filter: `PartitionKey eq 'friends' and RowKey ge '${pre}' and RowKey lt '${id.slice(0, 40)}~'` } })) { const d = fromEntity(e); friends.push({ myKid: d.myKid, otherKid: d.otherKid, name: d.otherName, at: d.at }); }
      return send(200, { account: clean("accounts", a), data, friends });
    }

    // video plays, added up per video
    if (op === "plays" && req.method === "GET") {
      const by = {}, devs = new Set();
      for (const { id, data: d } of await listColl("plays", 50000)) { const v = d.vid || id.split("_")[0]; devs.add(id.slice(id.indexOf("_") + 1));
        const o = by[v] || (by[v] = { id: v, title: "", plays: 0, devices: 0, done: 0, last: 0 });
        o.plays += d.n || 0; o.devices++; o.done += d.done || 0; if ((d.last || 0) >= o.last) { o.last = d.last || 0; o.title = d.t || o.title; } }
      return send(200, { videos: Object.values(by).sort((a, b) => b.plays - a.plays), devices: devs.size });
    }

    // site content shown to everyone: books, gallery, announcement, story media
    if (op === "content" && req.method === "GET") return send(200, { data: (await readDoc("public", "content")) || {} });
    if (op === "content" && req.method === "POST") {
      const d = (req.body || {}).data; if (!d || typeof d !== "object") return send(400, { error: "bad data" });
      const keep = {};
      if (Array.isArray(d.books)) keep.books = d.books.slice(0, 60).map(b => ({ t: String(b.t || "").slice(0, 80), d: String(b.d || "").slice(0, 160),
        a: (Array.isArray(b.a) ? b.a : []).filter(x => ["3-6", "7-10", "11+"].includes(x)), img: String(b.img || "").slice(0, 600) || undefined,
        href: String(b.href || "").slice(0, 300) || undefined, soon: b.soon ? 1 : undefined }));
      if (Array.isArray(d.gallery)) keep.gallery = d.gallery.slice(0, 120).map((g, i) => ({ id: "a" + String(g.id || i).replace(/[^a-zA-Z0-9]/g, "").slice(0, 20),
        type: ["رسمة", "حكاية", "قصيدة"].includes(g.type) ? g.type : "رسمة", title: String(g.title || "").slice(0, 80), kid: String(g.kid || "").slice(0, 20),
        age: String(g.age || "").slice(0, 20), ag: ["3-6", "7-10", "11+"].includes(g.ag) ? g.ag : "7-10", img: String(g.img || "").slice(0, 600) || undefined, text: String(g.text || "").slice(0, 3000) || undefined }));
      if (Array.isArray(d.videos)) keep.videos = d.videos.slice(0, 200).map((v, i) => ({ id: "v" + String(v.id || i).replace(/[^a-zA-Z0-9]/g, "").replace(/^v+/, "").slice(0, 20),
        cat: ["story", "short", "word", "song"].includes(v.cat) ? v.cat : "short", title: String(v.title || "").slice(0, 100), desc: String(v.desc || "").slice(0, 300) || undefined,
        video: String(v.video || "").slice(0, 600) || undefined, poster: String(v.poster || "").slice(0, 600) || undefined,
        phrase: String(v.phrase || "").slice(0, 120) || undefined, reply: String(v.reply || "").slice(0, 120) || undefined, tip: String(v.tip || "").slice(0, 400) || undefined,
        a: (Array.isArray(v.a) ? v.a : []).filter(x => ["3-6", "7-10", "11+"].includes(x)), soon: v.soon ? 1 : undefined }));
      for (const x of keep.videos || []) for (const f of ["video", "poster"]) if (x[f] && !/^(https:\/\/|[a-zA-Z0-9_./-]+$)/.test(x[f])) delete x[f];
      if (d.announce && typeof d.announce === "object") keep.announce = { on: !!d.announce.on, text: String(d.announce.text || "").slice(0, 300), link: String(d.announce.link || "").slice(0, 300) };
      if (d.story && typeof d.story === "object") keep.story = { video: String(d.story.video || "").slice(0, 600), audio: String(d.story.audio || "").slice(0, 600), poster: String(d.story.poster || "").slice(0, 600) };
      for (const k of ["books", "gallery"]) for (const x of keep[k] || []) for (const f of ["img", "href"]) if (x[f] && !/^(https:\/\/|#|[a-zA-Z0-9_./-]+$)/.test(x[f])) delete x[f];
      for (const f of ["video", "audio", "poster"]) if (keep.story && keep.story[f] && !/^(https:\/\/|[a-zA-Z0-9_./-]+$)/.test(keep.story[f])) keep.story[f] = "";
      const old = (await readDoc("public", "content")) || {};
      const next = Object.assign({}, old, keep, { at: Date.now(), by: me.u });
      await client().upsertEntity(toEntity("public", "content", next), "Replace");
      return send(200, { ok: true, data: next });
    }

    // any collection: list / read / edit / delete (private ones are read-only)
    if (op === "colls" && req.method === "GET") return send(200, { known: KNOWN, readonly: READONLY });
    if (op === "list" && req.method === "GET") {
      const c = String(req.query.name || ""); if (!okColl(c)) return send(400, { error: "bad name" });
      const docs = (await listColl(c, 1000)).map(d => ({ id: d.id, at: d.at, data: clean(c, d.data) }));
      return send(200, { docs, readonly: READONLY.includes(c) });
    }
    if (op === "doc" && req.method === "GET") {
      const c = String(req.query.coll || ""), id = String(req.query.id || ""); if (!okColl(c) || !okId(id)) return send(400, { error: "bad path" });
      const d = await readDoc(c, id); return send(200, { exists: d !== null, data: clean(c, d || {}) });
    }
    if (op === "doc" && req.method === "POST") {
      const b = req.body || {}; const c = String(b.coll || ""), id = String(b.id || "");
      if (!okColl(c) || !okId(id)) return send(400, { error: "bad path" });
      if (READONLY.includes(c)) return send(403, { error: "read only" });
      if (!b.data || typeof b.data !== "object") return send(400, { error: "bad data" });
      await client().upsertEntity(toEntity(c, id, b.data), "Replace");
      return send(200, { ok: true });
    }
    if (op === "del" && req.method === "POST") {
      const b = req.body || {}; const c = String(b.coll || ""), id = String(b.id || "");
      if (!okColl(c) || !okId(id)) return send(400, { error: "bad path" });
      if (READONLY.includes(c)) return send(403, { error: "read only" });
      try { await client().deleteEntity(c, id); } catch (e) { if (e.statusCode !== 404) throw e; }
      return send(200, { ok: true });
    }

    // ---- files: first-time setup, upload link, list, delete ----
    if (op === "mediasetup" && req.method === "POST") {
      const { svc, cont } = blobBits();
      let access = "blob";
      try { await cont.createIfNotExists({ access: "blob" }); await cont.setAccessPolicy("blob"); }
      catch (e) { access = "private"; await cont.createIfNotExists(); }
      const origin = String((req.body || {}).origin || "").replace(/\/$/, "");
      const origins = ["https://www.kidsmajlis.com", "https://kidsmajlis.com"]; if (/^https:\/\/[a-z0-9.-]+$/.test(origin) && !origins.includes(origin)) origins.push(origin);
      const props = await svc.getProperties();
      const rules = (props.cors || []).filter(r => !/x-ms-blob-type/.test(r.allowedHeaders || ""));
      rules.push({ allowedOrigins: origins.join(","), allowedMethods: "PUT,GET,HEAD,OPTIONS", allowedHeaders: "content-type,x-ms-blob-type,x-ms-blob-content-type,x-ms-version,x-ms-date", exposedHeaders: "etag", maxAgeInSeconds: 3600 });
      await svc.setProperties({ cors: rules.slice(-5) });
      return send(200, { ok: true, container: CONTAINER(), access, origins });
    }
    if (op === "upload" && req.method === "POST") {
      const b = req.body || {}; const type = String(b.type || "");
      if (!FILE_TYPES.test(type)) return send(400, { error: "file type not allowed" });
      const { B, cred, base } = blobBits();
      const folder = type.split("/")[0] === "application" ? "docs" : type.split("/")[0] + "s";
      const name = `${folder}/${new Date().toISOString().slice(0, 10)}-${C.randomBytes(3).toString("hex")}-${safeName(b.name)}`;
      const sas = B.generateBlobSASQueryParameters({ containerName: CONTAINER(), blobName: name, permissions: B.BlobSASPermissions.parse("cw"),
        startsOn: new Date(Date.now() - 5 * 60 * 1000), expiresOn: new Date(Date.now() + 3 * 60 * 60 * 1000), contentType: type, protocol: B.SASProtocol.Https }, cred).toString();
      const url = `${base}/${CONTAINER()}/${name.split("/").map(encodeURIComponent).join("/")}`;
      const meta = { name, url, type, size: +b.size || 0, title: String(b.title || b.name || "").slice(0, 120), ...libMeta(b), at: Date.now(), by: me.u };
      await client().upsertEntity(toEntity("media", C.createHash("sha256").update(name).digest("hex").slice(0, 40), meta), "Replace");
      return send(200, { uploadUrl: url + "?" + sas, url, name });
    }
    if (op === "media" && req.method === "GET") {
      const docs = (await listColl("media", 2000)).map(d => ({ id: d.id, ...d.data }));
      if (docs.length) { const bits = blobBits(); for (const f of docs) if (f.name) { f.view = viewUrl(bits, f.name); f.dl = viewUrl(bits, f.name, f.name.split("/").pop()); } }
      return send(200, { files: docs.sort((a, b) => b.at - a.at) });
    }
    // copy a file from a public https link (Azure Storage does the fetching, not this server)
    if (op === "importurl" && req.method === "POST") {
      const b = req.body || {}; const type = String(b.type || ""), src = String(b.url || "");
      if (!FILE_TYPES.test(type)) return send(400, { error: "file type not allowed" });
      if (!/^https:\/\/[a-z0-9.-]+\.[a-z]{2,}\//i.test(src) || src.length > 4000) return send(400, { error: "needs a public https link" });
      const { cont } = blobBits(); const folder = type.split("/")[0] === "application" ? "docs" : type.split("/")[0] + "s";
      const name = `${folder}/${new Date().toISOString().slice(0, 10)}-${C.randomBytes(3).toString("hex")}-${safeName(b.title)}.${type.split("/")[1].replace("jpeg", "jpg").replace("mpeg", "mp3").replace("quicktime", "mov").replace("x-", "")}`;
      const bl = cont.getBlockBlobClient(name);
      try { await bl.syncCopyFromURL(src); await bl.setHTTPHeaders({ blobContentType: type }); } catch (e) { context.log.error(e); return send(400, { error: "could not copy from that link (" + String(e.code || e.statusCode || "failed") + ")" }); }
      const size = (await bl.getProperties()).contentLength || 0, id = C.createHash("sha256").update(name).digest("hex").slice(0, 40);
      await client().upsertEntity(toEntity("media", id, { name, url: bl.url.split("?")[0], type, size, title: String(b.title || name).slice(0, 120), ...libMeta(b), at: Date.now(), by: me.u }), "Replace");
      return send(200, { ok: true, id, size });
    }
    // ---- Claude connector key: shown once when made; only its hash is kept ----
    if (op === "connector" && req.method === "GET") { const k = await readDoc("mcpkeys", "main"), u = await readDoc("mcpkeys", "used"); return send(200, { on: !!(k && k.h), at: k && k.at, last: k && u && u.h === k.h ? u.last : undefined }); }
    if (op === "connector" && req.method === "POST" && me.u !== "claude-connector") {
      if ((req.body || {}).off) { try { await client().deleteEntity("mcpkeys", "main"); } catch (e) { if (e.statusCode !== 404) throw e; } return send(200, { on: false }); }
      const key = "km_" + C.randomBytes(32).toString("hex");
      await client().upsertEntity(toEntity("mcpkeys", "main", { h: C.createHash("sha256").update(key).digest("hex"), at: Date.now() }), "Replace");
      return send(200, { on: true, key });
    }
    if (op === "mediaedit" && req.method === "POST") {
      const b = req.body || {}; const id = String(b.id || ""); if (!/^[a-f0-9]{40}$/.test(id)) return send(400, { error: "bad id" });
      const m = await readDoc("media", id); if (!m) return send(404, { error: "not found" });
      Object.assign(m, libMeta(b)); if (b.title) m.title = String(b.title).slice(0, 120);
      await client().upsertEntity(toEntity("media", id, m), "Replace");
      return send(200, { ok: true });
    }
    if (op === "mediadel" && req.method === "POST") {
      const id = String((req.body || {}).id || ""); if (!/^[a-f0-9]{40}$/.test(id)) return send(400, { error: "bad id" });
      const m = await readDoc("media", id); if (!m) return send(404, { error: "not found" });
      try { await blobBits().cont.deleteBlob(m.name); } catch (e) { if (e.statusCode !== 404) throw e; }
      await client().deleteEntity("media", id);
      return send(200, { ok: true });
    }
    return send(404, { error: "unknown" });
  } catch (e) {
    context.log.error(e);
    return send(e.status || 500, { error: e.status ? e.message : "server error", code: String(e.code || e.statusCode || "").slice(0, 40) });
  }
};

let lastTouch = 0;
// used by api/mcp (the Claude connector)
module.exports.lib = {
  readDoc,
  adminToken: u => sign({ u, exp: Date.now() + 60 * 1000 }),
  keyDoc: () => readDoc("mcpkeys", "main"),
  // last-used time sits in its own record, so it can never bring back a key that was turned off
  touchKey: async k => { const t = Date.now(); if (t - lastTouch > 60 * 1000) { lastTouch = t; try { await client().upsertEntity(toEntity("mcpkeys", "used", { h: k.h, last: t }), "Replace"); } catch (e) { /* only a last-used time */ } } },
};
