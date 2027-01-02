// Kids Majlis connector for Claude (MCP, Streamable HTTP, stateless): /api/mcp
// Every request needs the header X-API-Key (Claude only allows known header names; x-km-key also works). The key is made in /admin ("موصل Claude"); only its hash is stored, and turning it off there stops access at once.
// No delete tools here, and no access to children's private data (udata, friends, messages): those stay in /admin.
const C = require("crypto");
const admin = require("../admin/index.js");
const { adminToken, readDoc, keyDoc, touchKey } = admin.lib;

async function run(context, op, method, body, query) {
  const c = { bindingData: { op }, log: context.log, res: null };
  await admin(c, { method, body, query: query || {}, headers: { "x-admin-token": adminToken("claude-connector") } });
  if (c.res.status >= 300) throw new Error((c.res.body && c.res.body.error) || "error " + c.res.status);
  return c.res.body;
}
const S = (props, required) => ({ type: "object", properties: props || {}, required: required || [], additionalProperties: false });
const str = d => ({ type: "string", description: d });
const RO = { readOnlyHint: true, openWorldHint: false }, W = { readOnlyHint: false, destructiveHint: false, openWorldHint: false }, PUB = { readOnlyHint: false, destructiveHint: true, openWorldHint: true };
const day = t => t ? new Date(t).toISOString().slice(0, 16).replace("T", " ") : "";
const OPEN = ["public", "proofreaders", "reviews", "orders", "schools", "creators", "founders", "challenges", "media"];

const TOOLS = [
  { name: "site_overview", title: "Site overview", annotations: RO, inputSchema: S(),
    description: "Counts for kidsmajlis.com: accounts, visitors (Khalid's own devices counted apart), and video plays per video.",
    run: async ctx => { const [s, p, v] = [await run(ctx, "stats", "GET"), await run(ctx, "plays", "GET"), await visitors(ctx)];
      return { records: s.counts, visitors: v.summary, video_plays: p.videos.map(x => ({ ...x, last: day(x.last) })), devices_that_watched: p.devices }; } },
  { name: "list_visitors", title: "List visitors", annotations: RO, inputSchema: S({ limit: { type: "integer", minimum: 1, maximum: 500 } }),
    description: "Visitors to the site, one per device, with visits, first and last visit (UTC), device type, language, country (two letters, from the internet connection), time zone and where they came from. No names. Khalid's own devices are marked.",
    run: async (ctx, a) => { const v = await visitors(ctx); return { summary: v.summary, visitors: v.list.slice(0, a.limit || 100) }; } },
  { name: "list_users", title: "List registered users", annotations: RO, inputSchema: S({ limit: { type: "integer", minimum: 1, maximum: 1000 } }),
    description: "Registered adults' accounts: email, type, plan, sign-up date. Personal data: show it to Khalid only. Children's data is not available here.",
    run: async (ctx, a) => { const u = (await run(ctx, "users", "GET")).users; return { total: u.length, users: u.slice(0, a.limit || 200).map(x => ({ email: x.email, type: x.kind, plan: x.plan, signed_up: day(x.at) })) }; } },
  { name: "read_records", title: "Read site records", annotations: RO, inputSchema: S({ collection: { type: "string", enum: OPEN }, limit: { type: "integer", minimum: 1, maximum: 500 } }, ["collection"]),
    description: "Read one of the site's working collections, such as orders, schools, reviews or challenges. Long values are shortened.",
    run: async (ctx, a) => { const d = (await run(ctx, "list", "GET", null, { name: a.collection })).docs; const cut = v => typeof v === "string" && v.length > 400 ? v.slice(0, 400) + "…" : v && typeof v === "object" ? JSON.parse(JSON.stringify(v, (k, x) => typeof x === "string" && x.length > 400 ? x.slice(0, 400) + "…" : x)) : v;
      return { total: d.length, records: d.slice(0, a.limit || 100).map(x => ({ id: x.id, at: day(x.at), data: cut(x.data) })) }; } },
  { name: "get_site_content", title: "Get site content", annotations: RO, inputSchema: S(),
    description: "What is saved for the public site: videos, library books, gallery, announcement, story media. An empty videos list means the site shows its built-in list.",
    run: async ctx => (await run(ctx, "content", "GET")).data },
  { name: "set_videos", title: "Publish the videos list", annotations: PUB,
    description: "Replace the whole videos list on the PUBLIC site. Call get_site_content first and send every video to keep. Only with Khalid's clear yes. category: story, short, word or song. coming_soon true shows «قريبا» without playing. Site text is Arabic with no harakat.",
    inputSchema: S({ videos: { type: "array", maxItems: 200, items: S({ id: str("Keep the id of a video that exists"), cat: { type: "string", enum: ["story", "short", "word", "song"] }, title: str("Title"), desc: str("Short description"), video: str("https address, or a file name on the site"), poster: str("Cover image address"), phrase: str("Word of the week: the phrase"), reply: str("Word of the week: the reply"), tip: str("Word of the week: tip for parents"), coming_soon: { type: "boolean" } }, ["cat", "title"]) } }, ["videos"]),
    run: async (ctx, a) => ({ saved: (await run(ctx, "content", "POST", { data: { videos: a.videos.map(({ coming_soon, ...v }) => ({ ...v, soon: coming_soon ? 1 : undefined })) } })).data.videos }) },
  { name: "set_announcement", title: "Publish the announcement", annotations: PUB,
    description: "Show, change or hide the announcement at the top of the PUBLIC site. Only with Khalid's clear yes.",
    inputSchema: S({ show: { type: "boolean" }, text: str("Announcement text"), link: str("Optional link") }, ["show"]),
    run: async (ctx, a) => { const old = ((await run(ctx, "content", "GET")).data || {}).announce || {}; return { saved: (await run(ctx, "content", "POST", { data: { announce: { on: a.show, text: a.text === undefined ? old.text : a.text, link: a.link === undefined ? old.link : a.link } } })).data.announce }; } },
  { name: "list_files", title: "List library files", annotations: RO, inputSchema: S(),
    description: "Khalid's private file library in his Azure storage: title, work (group), type (final, draft, original), size. Use file_link to open one.",
    run: async ctx => ({ files: (await run(ctx, "media", "GET")).files.map(f => ({ id: f.id, title: f.title, group: f.group || "", label: f.label || "", type: f.type, mb: Math.round((f.size || 0) / 104857.6) / 10, saved: day(f.at) })) }) },
  { name: "file_link", title: "Get a private file link", annotations: RO, inputSchema: S({ id: str("File id from list_files") }, ["id"]),
    description: "A link that opens one library file for 12 hours. Anyone with the link can open it until then.",
    run: async (ctx, a) => { const f = (await run(ctx, "media", "GET")).files.find(x => x.id === a.id); if (!f) throw new Error("file not found"); return { title: f.title, watch: f.view, download: f.dl, works_for_hours: 12 }; } },
  { name: "label_file", title: "Rename or label a file", annotations: W, inputSchema: S({ id: str("File id from list_files"), title: str("New title"), group: str("Work it belongs to, such as شنطة الحبايب"), label: { type: "string", enum: ["final", "draft", "original", ""] } }, ["id"]),
    description: "Change a library file's title, work or type, for example to mark it as final.",
    run: async (ctx, a) => { const f = (await run(ctx, "media", "GET")).files.find(x => x.id === a.id); if (!f) throw new Error("file not found");
      await run(ctx, "mediaedit", "POST", { id: a.id, title: a.title || f.title, group: a.group === undefined ? f.group : a.group, label: a.label === undefined ? f.label : a.label }); return { ok: true }; } },
  { name: "save_file_from_url", title: "Save a file to the library", annotations: W,
    description: "Copy a file from a public https link into Khalid's private library. Azure fetches it, up to 256 MB. For a file with no link, use get_upload_link.",
    inputSchema: S({ url: str("Public https link to the file"), title: str("Title"), group: str("Work it belongs to"), label: { type: "string", enum: ["final", "draft", "original", ""] }, type: str("Content type, such as video/mp4 or image/png") }, ["url", "title", "type"]),
    run: async (ctx, a) => { const r = await run(ctx, "importurl", "POST", a); return { saved: true, id: r.id, mb: Math.round(r.size / 104857.6) / 10 }; } },
  { name: "get_upload_link", title: "Get an upload link", annotations: W,
    description: "Make a 3-hour link to upload one file into the library. Send the bytes with HTTP PUT, with headers x-ms-blob-type: BlockBlob and the same content-type. The host must be reachable from where the file is.",
    inputSchema: S({ name: str("File name"), type: str("Content type, such as video/mp4"), size: { type: "integer" }, title: str("Title"), group: str("Work it belongs to"), label: { type: "string", enum: ["final", "draft", "original", ""] } }, ["name", "type", "title"]),
    run: async (ctx, a) => ({ upload_url: (await run(ctx, "upload", "POST", a)).uploadUrl }) },
];
async function visitors(ctx) {
  const [a, m] = [(await run(ctx, "list", "GET", null, { name: "analytics" })).docs, (await run(ctx, "list", "GET", null, { name: "minedev" })).docs];
  const mine = new Set(m.filter(d => d.data.on).map(d => d.id));
  const list = a.map(d => ({ visitor: C.createHash("sha256").update(d.id).digest("hex").slice(0, 8), khalid: mine.has(d.id), visits: d.data.visits || 1, first: day(d.data.first || d.at), last: day(d.data.last || d.at), country: d.data.cc, time_zone: d.data.tz, device: d.data.dev, language: d.data.lang, came_from: d.data.src, minutes_on_site: Math.round((Number(d.data.secs) || 0) / 60) })).sort((x, y) => y.visits - x.visits);
  const o = list.filter(x => !x.khalid), sum = l => l.reduce((s, x) => s + x.visits, 0);
  return { list, summary: { different_visitors: o.length, their_visits: sum(o), came_back: o.filter(x => x.visits > 1).length, khalid_visits: sum(list) - sum(o) } };
}

module.exports = async function (context, req) {
  const send = (status, body) => { context.res = { status, headers: { "content-type": "application/json", "cache-control": "no-store", "x-robots-tag": "noindex" }, body }; };
  try {
    const k = await keyDoc(), given = String(req.headers["x-api-key"] || req.headers["x-km-key"] || "").trim();
    const h = C.createHash("sha256").update(given).digest("hex");
    if (!k || !k.h || given.length < 40 || !C.timingSafeEqual(Buffer.from(h), Buffer.from(k.h))) return send(403, { error: "key needed" });
    if (req.method !== "POST") return send(405, { error: "use POST" });
    const m = req.body;
    if (!m || typeof m !== "object" || Array.isArray(m) || m.jsonrpc !== "2.0") return send(400, { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid request" } });
    if (m.id === undefined || m.id === null) { context.res = { status: 202, body: null }; return; }
    const ok = result => send(200, { jsonrpc: "2.0", id: m.id, result }), no = (code, message) => send(200, { jsonrpc: "2.0", id: m.id, error: { code, message } });
    const p = m.params || {};
    if (m.method === "initialize") return ok({ protocolVersion: ["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"].includes(p.protocolVersion) ? p.protocolVersion : "2025-06-18", capabilities: { tools: {} }, serverInfo: { name: "kidsmajlis", title: "Kids Majlis", version: "1.0.0" },
      instructions: "Khalid's children's site kidsmajlis.com. Tools whose titles say Publish change the public site at once: ask Khalid first. Files in the library are private." });
    if (m.method === "ping") return ok({});
    if (m.method === "tools/list") return ok({ tools: TOOLS.map(({ run, ...t }) => t) });
    if (m.method === "tools/call") {
      const t = TOOLS.find(x => x.name === p.name); if (!t) return no(-32602, "Unknown tool");
      const a = p.arguments && typeof p.arguments === "object" ? p.arguments : {};
      const miss = t.inputSchema.required.find(r => a[r] === undefined); if (miss) return ok({ isError: true, content: [{ type: "text", text: "Missing: " + miss }] });
      if (t.name === "read_records" && !OPEN.includes(a.collection)) return ok({ isError: true, content: [{ type: "text", text: "That collection is not available here." }] });
      if (t.name === "set_videos" && !Array.isArray(a.videos)) return ok({ isError: true, content: [{ type: "text", text: "videos must be a list" }] });
      await touchKey(k);
      try { return ok({ content: [{ type: "text", text: JSON.stringify(await t.run(context, a)) }] }); }
      catch (e) { context.log.error(e); return ok({ isError: true, content: [{ type: "text", text: String(e.message || "error").slice(0, 200) }] }); }
    }
    return no(-32601, "Method not found");
  } catch (e) { context.log.error(e); return send(500, { error: "server error" }); }
};
