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

module.exports = async function (context, req) {
  const send = (status, body) => { context.res = { status, headers: { "content-type": "application/json", "cache-control": "no-store" }, body }; };
  try {
    if (!process.env.STORAGE_CONNECTION) return send(503, { error: "storage not configured" });
    const op = context.bindingData.op;
    if (op === "whoami") return send(200, { owner: isOwner(req) });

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
    return send(404, { error: "unknown" });
  } catch (e) {
    context.log.error(e);
    return send(e.status || 500, { error: e.status ? e.message : "server error" });
  }
};
