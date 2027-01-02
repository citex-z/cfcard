/**
 * 卡密验证后端 —— Cloudflare Pages Functions + D1 版
 *
 * D1 是 Cloudflare 免费的 SQLite 数据库（免费套餐无需绑卡）。
 * 与 R2 版接口完全一致，只是数据层换成 SQL。
 *
 * 数据库绑定名 DB。
 *
 * 接口：
 *   POST /api/verify    卡密验证/绑定
 *   POST /api/heartbeat 校验已有绑定，不创建绑定
 *   POST /api/check     APK 签名校验
 *   GET  /api/notice    应用公告
 *   POST /api/admin     管理接口（act 分发）
 */

import { hashPassword, verifyPassword } from "../lib/password.js";
import { randomToken, sha256Hex, generateCardKey, generateAppId, nowIso, today, json } from "../lib/util.js";
import { md5 } from "../lib/md5.js";

const DB = env => env.DB;
const TOKEN_TTL = 86400 * 30;

/** 严格校验 YYYYMMDD，避免 SQLite 保存不存在的日期（如 20261399）。 */
function parseExpiry(raw) {
  const digits = String(raw || "").replace(/-/g, "");
  if (!/^\d{8}$/.test(digits)) return null;
  const year = Number(digits.slice(0, 4));
  const month = Number(digits.slice(4, 6));
  const day = Number(digits.slice(6, 8));
  const d = new Date(Date.UTC(year, month - 1, day));
  if (d.getUTCFullYear() !== year || d.getUTCMonth() !== month - 1 || d.getUTCDate() !== day) return null;
  return `${digits.slice(0, 4)}-${digits.slice(4, 6)}-${digits.slice(6, 8)}`;
}

/** 两个 YYYY-MM-DD 相差的天数（to - from）。 */
function daysBetween(from, to) {
  const a = Date.parse(from + "T00:00:00Z"), b = Date.parse(to + "T00:00:00Z");
  if (isNaN(a) || isNaN(b)) return null;
  return Math.round((b - a) / 86400000);
}

/** 剩余天数：永久 -1，未激活/无到期日 null。 */
function daysLeft(expiry, dur) {
  if (dur < 0) return -1;
  if (!expiry) return null;
  const d = daysBetween(today(), expiry);
  return d == null ? null : Math.max(0, d);
}

/** 今天往后 N 天的 YYYY-MM-DD（与 today() 同一时区口径）。 */
function addDays(days) {
  const d = new Date();
  d.setDate(d.getDate() + days);
  const p = n => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}`;
}

/* ---------- 建表（幂等，首次请求自动建） ---------- */
let schemaReady = false;
async function ensureSchema(env) {
  if (schemaReady) return;
  // 表结构在建表.sql 里，已在 D1 控制台手动执行过。
  // 这里只做一次探测：确认 admin 表存在，不存在则给出明确提示。
  try {
    await DB(env).prepare("SELECT 1 FROM admin LIMIT 1").first();
  } catch (e) {
    throw new Error("数据库表尚未创建，请先在 D1 控制台执行 建表.sql（原始错误：" + (e.message || e) + "）");
  }
  // 老库补 note 列、建验证日志表（幂等）
  try {
    await DB(env).prepare("SELECT duration_days, activated_at FROM bindings LIMIT 1").first();
  } catch (e) {
    try { await DB(env).prepare("ALTER TABLE bindings ADD COLUMN duration_days INTEGER DEFAULT 0").run(); } catch (e2) { }
    try { await DB(env).prepare("ALTER TABLE bindings ADD COLUMN activated_at TEXT DEFAULT ''").run(); } catch (e2) { }
  }
  try {
    await DB(env).prepare("SELECT note FROM bindings LIMIT 1").first();
  } catch (e) {
    try { await DB(env).prepare("ALTER TABLE bindings ADD COLUMN note TEXT DEFAULT ''").run(); } catch (e2) { }
  }
  try {
    await DB(env).prepare("SELECT 1 FROM verify_logs LIMIT 1").first();
  } catch (e) {
    try {
      await DB(env).prepare("CREATE TABLE IF NOT EXISTS verify_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, app_id TEXT NOT NULL DEFAULT '', card_key TEXT NOT NULL DEFAULT '', device_id TEXT DEFAULT '', result TEXT DEFAULT '', message TEXT DEFAULT '', ip TEXT DEFAULT '', created_at TEXT DEFAULT (datetime('now')))").run();
      await DB(env).prepare("CREATE INDEX IF NOT EXISTS idx_logs_app ON verify_logs(app_id, id)").run();
      await DB(env).prepare("CREATE INDEX IF NOT EXISTS idx_logs_card ON verify_logs(card_key)").run();
    } catch (e2) { }
  }
  // 老库补 secret 列（幂等）：用于 /api/check 响应签名
  try {
    await DB(env).prepare("SELECT secret FROM apps LIMIT 1").first();
  } catch (e) {
    try { await DB(env).prepare("ALTER TABLE apps ADD COLUMN secret TEXT DEFAULT ''").run(); } catch (e2) { }
  }
  schemaReady = true;
}



/* ============================== 客户端接口 ============================== */

/**
 * 取请求参数。网页后台发 multipart/form-data，安卓 App 端发
 * application/x-www-form-urlencoded；formData() 对后者在个别边缘环境会返回
 * null，所以留一个手工解析的兜底。
 */
async function formOf(request) {
  const q = await request.formData().catch(() => null);
  if (q) return q;
  const ct = request.headers.get("content-type") || "";
  if (!ct.startsWith("application/x-www-form-urlencoded")) return null;
  const text = await request.text().catch(() => "");
  const map = {};
  new URLSearchParams(text).forEach((v, k) => { map[k] = v; });
  return { get: k => (k in map ? map[k] : null) };
}

async function handleVerify(request, env, allowBind = true) {
  await ensureSchema(env);
  const form = await formOf(request);
  if (!form) return json({ status: "error", message: "请求格式错误" });
  // 输入归一化：卡密只可能是大写字母数字，用户常带空格/横线/小写，统一处理；
  // 设备号去空白并限长，防超长串写库。
  const app_id = (form.get("app_id") || "").trim().toUpperCase();
  const card_key = (form.get("card_key") || "").replace(/[^0-9A-Za-z]/g, "").toUpperCase();
  const device_id = (form.get("device_id") || "").trim().slice(0, 128);
  if (card_key.length > 64) return json({ status: "error", message: "卡密格式不正确" });

  let out = await verifyCore(env, app_id, card_key, device_id, allowBind);
  await logVerify(env, request, app_id, card_key, device_id, out.status, out.message || "");
  return json(out);
}

/** 验证/心跳的统一逻辑，结果对象由外面记录日志后返回。 */
async function verifyCore(env, app_id, card_key, device_id, allowBind) {
  if (!app_id) return { status: "error", message: "缺少应用ID" };
  if (!device_id) return { status: "error", message: "缺少设备ID" };
  const db = DB(env);
  const date = today();
  const readState = () => db.prepare(`
    SELECT a.status AS app_status, b.id, b.device_id, b.banned, b.expiry_date,
           COALESCE(b.duration_days, 0) AS duration_days, COALESCE(b.activated_at, '') AS activated_at
      FROM apps a LEFT JOIN bindings b ON b.app_id = a.app_id AND b.card_key = ?
     WHERE a.app_id = ? ORDER BY b.id LIMIT 1
  `).bind(card_key, app_id).first();
  const statusError = row => {
    if (!row) return "应用不存在";
    if (row.app_status === 0) return "应用已被封禁";
    if (row.id == null) return "卡密不存在";
    if (row.banned === 1) return "卡密已被封禁";
    const dur = Number(row.duration_days || 0);
    if (dur < 0) return null;                                   // 永久卡
    if (dur > 0 && !row.activated_at) return null;              // 时长卡未激活，还没开始计时
    if (row.expiry_date && row.expiry_date < date) return "卡密已过期";
    return null;
  };
  let card = await readState();
  let error = statusError(card);
  if (error) return { status: "error", message: error };

  if (!card.device_id) {
    if (!allowBind) return { status: "error", message: "卡密未绑定，请重新验证" };
    // 以数据库的条件更新为准，避免两个首次请求互相覆盖。
    // 时长卡在首次绑定时激活并从当天起算到期日（永久卡不算）
    const dur = Number(card.duration_days || 0);
    const bound = await db.prepare(`
      UPDATE bindings SET device_id = ?, bind_date = ?,
        activated_at = CASE WHEN COALESCE(activated_at, '') = '' THEN ? ELSE activated_at END,
        expiry_date = CASE WHEN COALESCE(activated_at, '') = '' AND ? > 0 THEN ? ELSE expiry_date END
       WHERE id = ? AND app_id = ? AND card_key = ?
         AND COALESCE(device_id, '') = '' AND COALESCE(banned, 0) != 1
         AND (COALESCE(expiry_date, '') = '' OR expiry_date >= ?)
         AND EXISTS (SELECT 1 FROM apps WHERE app_id = bindings.app_id AND COALESCE(status, 1) != 0)
       RETURNING expiry_date, activated_at
    `).bind(device_id, nowIso(), nowIso(), dur, addDays(dur > 0 ? dur : 0), card.id, app_id, card_key, date).first();
    if (bound) return { status: "success", message: "卡密绑定成功", expiry_date: bound.expiry_date,
        activated_at: bound.activated_at, days_left: daysLeft(bound.expiry_date, dur) };
    card = await readState();
    error = statusError(card);
    if (error) return { status: "error", message: error };
    if (!card.device_id) return { status: "error", message: "卡密状态已变化，请重试" };
  }
  if (card.device_id === device_id) {
    return { status: "success", message: "验证成功", expiry_date: card.expiry_date,
             activated_at: card.activated_at,
             days_left: daysLeft(card.expiry_date, Number(card.duration_days || 0)) };
  }
  return { status: "error", message: "该卡密已绑定到其他设备" };
}

/** 验证日志：失败不影响验证结果，顺手清理 30 天前的旧记录。 */
async function logVerify(env, request, appId, cardKey, deviceId, result, message) {
  try {
    const ip = ((request.headers.get("cf-connecting-ip") || request.headers.get("x-forwarded-for") || "")
      .split(",")[0] || "").trim();
    await DB(env).prepare(
      "INSERT INTO verify_logs (app_id, card_key, device_id, result, message, ip) VALUES (?, ?, ?, ?, ?, ?)"
    ).bind(appId || "", cardKey || "", deviceId || "", result || "", message || "", ip).run();
    if (Math.random() < 0.02) {
      await DB(env).prepare("DELETE FROM verify_logs WHERE created_at < datetime('now', '-30 day')").run();
    }
  } catch (e) { }
}

async function handleCheck(request, env) {
  await ensureSchema(env);
  const form = await formOf(request);
  if (!form) return json({ status: "ok" });
  const app_id = (form.get("app_id") || "").trim();
  const sig_cert = form.get("sig_cert") || "";
  if (!app_id) return json({ status: "ok" });

  const app = await DB(env).prepare("SELECT sig_md5, sig_sha1, sig_sha256, secret FROM apps WHERE app_id = ?").bind(app_id).first();
  if (!app) return json({ status: "ok" });
  const ok = () => signedOk(app, app_id);
  if (!(app.sig_md5 || app.sig_sha1 || app.sig_sha256)) return ok();
  if (!sig_cert) return ok();   // 取不到证书时放行，不能误判成破解

  const b64 = sig_cert.replace(/-/g, "+").replace(/_/g, "/");
  let certBytes;
  try {
    certBytes = Uint8Array.from(atob(b64.padEnd(Math.ceil(b64.length / 4) * 4, "=")), c => c.charCodeAt(0));
  } catch (e) {
    return ok();   // 非法 base64 同理：放行而不是 500
  }
  const md5fp = await md5Hex(certBytes);
  const sha1 = await digestHex("SHA-1", certBytes);
  const sha256 = await digestHex("SHA-256", certBytes);

  const norm = s => (s || "").toLowerCase().replace(/[^a-f0-9]/g, "");
  for (const [stored, computed] of [[app.sig_md5, md5fp], [app.sig_sha1, sha1], [app.sig_sha256, sha256]]) {
    if (stored && norm(stored) !== norm(computed)) return json({ status: "crack", message: "请勿破解" });
  }
  return ok();
}

async function handleNotice(request, env) {
  await ensureSchema(env);
  const url = new URL(request.url);
  const app_id = (url.searchParams.get("app_id") || "").trim();
  if (!app_id) return json({ notice: "" });
  const app = await DB(env).prepare("SELECT status, notice FROM apps WHERE app_id = ?").bind(app_id).first();
  if (!app || app.status === 0) return json({ notice: "" });
  return json({ notice: app.notice || "" });
}

/* ============================== 管理端接口 ============================== */

async function handleAdmin(request, env) {
  await ensureSchema(env);
  const form = await formOf(request);
  const q = form || new URL(request.url).searchParams;
  const get = k => (q.get(k) || "").trim();
  const act = get("act");
  if (!act) return json({ ok: false, msg: "缺少 act 参数" });

  if (act === "login") {
    const u = get("username"), p = get("password");
    if (!u || !p) return json({ ok: false, msg: "请输入用户名和密码" });
    const admin = await DB(env).prepare("SELECT username, password_hash, salt FROM admin WHERE username = ?").bind(u).first();
    if (!admin) return json({ ok: false, msg: "用户名或密码错误" });
    if (!(await verifyPassword(p, admin.salt, admin.password_hash))) return json({ ok: false, msg: "用户名或密码错误" });
    const token = await issueToken(env, u);
    return json({ ok: true, token, username: u });
  }

  const rawToken = get("token");
  const tokenHash = rawToken ? await sha256Hex(rawToken) : "";
  const username = await checkTokenHash(env, tokenHash);
  if (!username) return json({ ok: false, msg: "登录已失效，请重新登录" });

  switch (act) {
    case "logout": {
      await DB(env).prepare("DELETE FROM api_tokens WHERE token_hash = ?").bind(tokenHash).run();
      return json({ ok: true });
    }
    case "ping":
      return json({ ok: true, username });

    case "overview": return await overview(env, username);
    case "apps": return await listApps(env);
    case "create_app": return await createApp(env, get("app_name"));
    case "ban_app": return await setAppStatus(env, get("app_id"), 0);
    case "unban_app": return await setAppStatus(env, get("app_id"), 1);
    case "delete_app": return await deleteApp(env, get("app_id"));
    case "set_notice": return await setNotice(env, get("app_id"), get("notice"));
    case "app_secret": return await appSecret(env, get("app_id"));
    case "set_signature": return await setSignature(env, get("app_id"), get("sig_md5"), get("sig_sha1"), get("sig_sha256"));

    case "cards": return await listCards(env, get("app_id"), get("keyword"), parseInt(get("limit") || "200", 10));
    case "generate_cards": return await generateCards(env, get("app_id"), get("expiry_date"),
        parseInt(get("quantity"), 10), parseInt(get("duration_days"), 10) || 0, get("note"),
        get("card_type"));
    case "ban_card": return await setCardBanned(env, get("app_id"), get("card_key"), 1);
    case "unban_card": return await setCardBanned(env, get("app_id"), get("card_key"), 0);
    case "unbind_card": return await unbindCard(env, get("app_id"), get("card_key"));
    case "delete_card": return await deleteCard(env, get("app_id"), get("card_key"));
    case "set_card_note": return await setCardNote(env, get("app_id"), get("card_key"), get("note"));
    case "bulk_cards": return await bulkCards(env, get("app_id"), get("op"), get("keys"));
    case "logs": return await listLogs(env, get("app_id"), get("card_key"), parseInt(get("limit") || "100", 10));
    case "update_expiry": return await updateExpiry(env, get("app_id"), get("card_key"), get("new_expiry"));
    case "change_password": return await changePassword(env, username, get("old_password"), get("new_password"), get("new_password2"));
  }
  return json({ ok: false, msg: "未知操作：" + act });
}

/* ------------------------------ 概览 ------------------------------ */

async function overview(env, username) {
  const t = today();
  // 一次扫描出全部统计（原来 6 次 COUNT 各自扫一遍表）
  const row = await DB(env).prepare(
    `SELECT
       (SELECT COUNT(*) FROM apps) AS apps,
       (SELECT COUNT(*) FROM apps WHERE status = 0) AS apps_banned,
       COUNT(*) AS cards,
       SUM(CASE WHEN device_id != '' THEN 1 ELSE 0 END) AS bound,
       SUM(CASE WHEN expiry_date < ? THEN 1 ELSE 0 END) AS expired,
       SUM(CASE WHEN banned = 1 THEN 1 ELSE 0 END) AS cards_banned
     FROM bindings`
  ).bind(t).first();
  const n = v => Number(v || 0);
  const stats = {
    apps: n(row.apps), apps_banned: n(row.apps_banned),
    cards: n(row.cards), bound: n(row.bound),
    expired: n(row.expired), cards_banned: n(row.cards_banned),
  };
  stats.unbound = stats.cards - stats.bound;
  const recent = await DB(env).prepare(
    "SELECT app_id, card_key, device_id, bind_date, banned, expiry_date FROM bindings ORDER BY id DESC LIMIT 10"
  ).all();
  return json({ ok: true, stats, recent: recent.results || [], username });
}

/* ------------------------------ 应用 ------------------------------ */

async function listApps(env) {
  const r = await DB(env).prepare(
    `SELECT a.app_id, a.app_name, a.status, a.notice, a.sig_md5, a.sig_sha1, a.sig_sha256, a.created_at,
            (SELECT COUNT(*) FROM bindings b WHERE b.app_id = a.app_id) AS card_count
       FROM apps a ORDER BY a.created_at DESC, a.app_id DESC`
  ).all();
  const apps = (r.results || []).map(a => ({ ...a, sig_on: !!(a.sig_md5 || a.sig_sha1 || a.sig_sha256) }));
  return json({ ok: true, apps });
}

async function createApp(env, name) {
  if (!name) return json({ ok: false, msg: "应用名不能为空" });
  // 直接 INSERT，只有极低概率的随机 ID 碰撞才重试；避免应用越多每次创建都全表扫描。
  for (let attempt = 0; attempt < 5; attempt++) {
    const appId = generateAppId();
    try {
      await DB(env).prepare("INSERT INTO apps (app_id, app_name) VALUES (?, ?)").bind(appId, name).run();
      return json({ ok: true, app_id: appId, app_name: name, msg: "应用创建成功" });
    } catch (e) {
      // 主键冲突才重试，其他数据库错误必须抛给统一错误处理。
      const text = String(e?.message || e);
      if (!/unique|constraint|primary key/i.test(text)) throw e;
    }
  }
  return json({ ok: false, msg: "应用ID生成冲突，请重试" });
}

async function setAppStatus(env, appId, status) {
  if (!appId) return json({ ok: false, msg: "缺少应用ID" });
  await DB(env).prepare("UPDATE apps SET status = ? WHERE app_id = ?").bind(status, appId).run();
  return json({ ok: true, msg: status === 0 ? "应用已封禁" : "应用已解封" });
}

async function deleteApp(env, appId) {
  if (!appId) return json({ ok: false, msg: "缺少应用ID" });
  // 不用 batch()：Cloudflare 打包时会丢掉 batch 对象里的 sql 字段
  await DB(env).prepare("DELETE FROM bindings WHERE app_id = ?").bind(appId).run();
  await DB(env).prepare("DELETE FROM apps WHERE app_id = ?").bind(appId).run();
  return json({ ok: true, msg: "应用及其卡密已删除" });
}

async function setNotice(env, appId, notice) {
  if (!appId) return json({ ok: false, msg: "请选择应用" });
  await DB(env).prepare("UPDATE apps SET notice = ? WHERE app_id = ?").bind(notice, appId).run();
  return json({ ok: true, msg: notice ? "公告已保存" : "公告已清除", notice });
}

async function setSignature(env, appId, md5v, sha1, sha256) {
  if (!appId) return json({ ok: false, msg: "请选择应用" });
  const norm = s => (s || "").toLowerCase().replace(/[^a-f0-9]/g, "");
  md5v = norm(md5v); sha1 = norm(sha1); sha256 = norm(sha256);
  for (const [s, len, label] of [[md5v, 32, "MD5"], [sha1, 40, "SHA1"], [sha256, 64, "SHA256"]]) {
    if (s && s.length !== len) return json({ ok: false, msg: `${label} 长度不对（应为 ${len} 位十六进制）` });
  }
  await DB(env).prepare("UPDATE apps SET sig_md5 = ?, sig_sha1 = ?, sig_sha256 = ? WHERE app_id = ?")
    .bind(md5v, sha1, sha256, appId).run();
  const on = !!(md5v || sha1 || sha256);
  return json({ ok: true, msg: on ? "签名指纹已保存" : "签名校验已关闭", sig_on: on });
}

/* ------------------------------ 卡密 ------------------------------ */

async function listCards(env, appId, keyword, limit) {
  if (!limit || limit <= 0 || limit > 1000) limit = 200;
  let sql = "SELECT app_id, card_key, device_id, bind_date, banned, expiry_date, note,"
          + " COALESCE(duration_days, 0) AS duration_days, COALESCE(activated_at, '') AS activated_at"
          + " FROM bindings WHERE 1=1";
  const args = [];
  if (appId) { sql += " AND app_id = ?"; args.push(appId); }
  if (keyword) {
    sql += " AND (card_key LIKE ? OR device_id LIKE ? OR note LIKE ?)";
    args.push(`%${keyword}%`, `%${keyword}%`, `%${keyword}%`);
  }
  sql += " ORDER BY id DESC LIMIT ?";
  args.push(limit);
  const r = await DB(env).prepare(sql).bind(...args).all();
  return json({ ok: true, cards: r.results || [] });
}

async function generateCards(env, appId, expiryRaw, qty, durationDays, note, cardType) {
  if (!appId) return json({ ok: false, msg: "请先选择应用" });
  if (!(await DB(env).prepare("SELECT 1 FROM apps WHERE app_id = ?").bind(appId).first()))
    return json({ ok: false, msg: "应用不存在" });
  if (!(qty > 0 && qty <= 100)) return json({ ok: false, msg: "生成数量需在 1~100 之间" });
  // 卡密类型：day/week/month/year/permanent，或自定义天数，或直接指定到期日
  const TYPE_DAYS = { day: 1, week: 7, month: 30, year: 365 };
  let dur = 0, exp = "";
  if (cardType === "permanent") {
    dur = -1;
    exp = "9999-12-31";
  } else if (TYPE_DAYS[cardType]) {
    dur = TYPE_DAYS[cardType];
    exp = "";                       // 激活时才算到期日
  } else if (durationDays && durationDays > 0) {
    if (durationDays > 3650) return json({ ok: false, msg: "时长需在 1~3650 天之间" });
    dur = durationDays;
    exp = "";
  } else {
    exp = parseExpiry(expiryRaw);
    if (!exp) return json({ ok: false, msg: "请选卡密类型，或填写有效日期（YYYYMMDD）" });
  }
  const noteVal = (note || "").trim().slice(0, 64);

  // 三个绑定参数；整批无冲突时才写入，不把历史卡密拉回应用层。
  const db = DB(env);
  const insert = db.prepare(`
    WITH input(app_id, expiry_date, keys_json) AS (VALUES (?, ?, ?)),
         candidates(card_key) AS (SELECT value FROM input, json_each(keys_json))
    INSERT INTO bindings (app_id, card_key, expiry_date, note, duration_days)
    SELECT app_id, card_key, expiry_date, ?, ? FROM input CROSS JOIN candidates
     WHERE EXISTS (SELECT 1 FROM apps a WHERE a.app_id = input.app_id)
       AND NOT EXISTS (
         SELECT 1 FROM candidates c JOIN bindings b ON b.card_key = c.card_key
          WHERE b.app_id = input.app_id
       )
    RETURNING card_key
  `);
  for (let attempt = 0; attempt < 5; attempt++) {
    const candidates = new Set();
    for (let i = 0; i < qty * 2 && candidates.size < qty; i++) candidates.add(generateCardKey());
    if (candidates.size !== qty) continue;
    const { results = [] } = await insert.bind(appId, exp, JSON.stringify([...candidates]), noteVal, dur).all();
    if (results.length === qty) {
      const keys = results.map(row => row.card_key);
      return json({ ok: true, keys, msg: `成功生成 ${keys.length} 张卡密` });
    }
  }
  return json({ ok: false, msg: "生成失败，请重试" });
}

async function setCardNote(env, appId, cardKey, note) {
  if (!cardKey) return json({ ok: false, msg: "缺少卡密" });
  const v = (note || "").trim().slice(0, 64);
  await DB(env).prepare("UPDATE bindings SET note = ? WHERE card_key = ? AND app_id = ?").bind(v, cardKey, appId).run();
  return json({ ok: true, msg: v ? "备注已保存" : "备注已清除", note: v });
}

/** 批量操作：ban / unban / unbind / delete，一次最多 500 张。 */
async function bulkCards(env, appId, op, keysJson) {
  if (!appId) return json({ ok: false, msg: "请先选择应用" });
  let keys;
  try { keys = JSON.parse(keysJson || "[]"); } catch (e) { keys = []; }
  if (op === "delete_expired") {
    // 只删真正到期的：永久卡、未激活的时长卡都不动
    const res2 = await DB(env).prepare(
      `DELETE FROM bindings WHERE app_id = ?
         AND COALESCE(duration_days, 0) >= 0
         AND COALESCE(expiry_date, '') != '' AND expiry_date < ?
         AND NOT (COALESCE(duration_days, 0) > 0 AND COALESCE(activated_at, '') = '')`
    ).bind(appId, today()).run();
    const changes2 = res2 && res2.meta ? Number(res2.meta.changes || 0) : 0;
    return json({ ok: true, msg: `已清理 ${changes2} 张过期卡密`, changes: changes2 });
  }
  if (!Array.isArray(keys)) return json({ ok: false, msg: "卡密列表格式错误" });
  if (!Array.isArray(keys) || keys.length === 0) return json({ ok: false, msg: "没有选中卡密" });
  if (keys.length > 500) return json({ ok: false, msg: "一次最多处理 500 张" });
  const sel = "SELECT value FROM json_each(?)";
  const arg = JSON.stringify(keys.map(String));
  const db = DB(env);
  let res;
  if (op === "ban")
    res = await db.prepare("UPDATE bindings SET banned = 1 WHERE app_id = ? AND card_key IN (" + sel + ")").bind(appId, arg).run();
  else if (op === "unban")
    res = await db.prepare("UPDATE bindings SET banned = 0 WHERE app_id = ? AND card_key IN (" + sel + ")").bind(appId, arg).run();
  else if (op === "unbind")
    res = await db.prepare("UPDATE bindings SET device_id = '', bind_date = '' WHERE app_id = ? AND card_key IN (" + sel + ")").bind(appId, arg).run();
  else if (op === "delete")
    res = await db.prepare("DELETE FROM bindings WHERE app_id = ? AND card_key IN (" + sel + ")").bind(appId, arg).run();
  else
    return json({ ok: false, msg: "未知批量操作：" + op });
  const changes = res && res.meta ? Number(res.meta.changes || 0) : keys.length;
  return json({ ok: true, msg: `已处理 ${changes} 张`, changes });
}

async function listLogs(env, appId, cardKey, limit) {
  if (!limit || limit <= 0 || limit > 500) limit = 100;
  let sql = "SELECT id, app_id, card_key, device_id, result, message, ip, created_at FROM verify_logs WHERE 1=1";
  const args = [];
  if (appId) { sql += " AND app_id = ?"; args.push(appId); }
  if (cardKey) { sql += " AND card_key = ?"; args.push(cardKey); }
  sql += " ORDER BY id DESC LIMIT ?";
  args.push(limit);
  const r = await DB(env).prepare(sql).bind(...args).all();
  return json({ ok: true, logs: r.results || [] });
}

async function setCardBanned(env, appId, cardKey, banned) {
  if (!cardKey) return json({ ok: false, msg: "缺少卡密" });
  await DB(env).prepare("UPDATE bindings SET banned = ? WHERE card_key = ? AND app_id = ?").bind(banned, cardKey, appId).run();
  return json({ ok: true, msg: banned ? "卡密已封禁" : "卡密已解封" });
}

async function unbindCard(env, appId, cardKey) {
  if (!cardKey) return json({ ok: false, msg: "缺少卡密" });
  await DB(env).prepare("UPDATE bindings SET device_id = '', bind_date = '' WHERE card_key = ? AND app_id = ?").bind(cardKey, appId).run();
  return json({ ok: true, msg: "设备已解绑" });
}

async function deleteCard(env, appId, cardKey) {
  if (!cardKey) return json({ ok: false, msg: "缺少卡密" });
  await DB(env).prepare("DELETE FROM bindings WHERE card_key = ? AND app_id = ?").bind(cardKey, appId).run();
  return json({ ok: true, msg: "卡密已删除" });
}

async function updateExpiry(env, appId, cardKey, newExpiry) {
  const date = parseExpiry(newExpiry);
  if (!cardKey || !date) return json({ ok: false, msg: "参数不完整或日期格式无效（YYYYMMDD）" });
  await DB(env).prepare("UPDATE bindings SET expiry_date = ? WHERE card_key = ? AND app_id = ?").bind(date, cardKey, appId).run();
  return json({ ok: true, msg: `到期时间已修改为 ${date}` });
}

async function changePassword(env, username, oldPw, newPw, newPw2) {
  if (!newPw || newPw !== newPw2) return json({ ok: false, msg: "两次输入的新密码不一致" });
  const admin = await DB(env).prepare("SELECT username, password_hash, salt FROM admin WHERE username = ?").bind(username).first();
  if (!admin) return json({ ok: false, msg: "管理员不存在" });
  if (!(await verifyPassword(oldPw, admin.salt, admin.password_hash))) return json({ ok: false, msg: "原密码错误" });
  const { salt, hash } = await hashPassword(newPw);
  await DB(env).prepare("UPDATE admin SET password_hash = ?, salt = ? WHERE username = ?").bind(hash, salt, username).run();
  return json({ ok: true, msg: "密码修改成功" });
}

/* ------------------------------ token ------------------------------ */

async function issueToken(env, username) {
  const token = randomToken(24);
  const now = Date.now();
  await DB(env).prepare("INSERT INTO api_tokens (token_hash, username, created_at, expires_at) VALUES (?, ?, ?, ?)")
    .bind(await sha256Hex(token), username, now, now + TOKEN_TTL * 1000).run();
  await DB(env).prepare("DELETE FROM api_tokens WHERE expires_at < ?").bind(now).run();
  return token;
}
async function checkToken(env, token) {
  if (!token) return null;
  return checkTokenHash(env, await sha256Hex(token));
}
/** 用已算好的 token 哈希校验，省一次 sha256（handleAdmin 里 logout 也要用）。 */
async function checkTokenHash(env, tokenHash) {
  if (!tokenHash) return null;
  const row = await DB(env).prepare("SELECT username, expires_at FROM api_tokens WHERE token_hash = ?")
    .bind(tokenHash).first();
  if (!row) return null;
  if (row.expires_at < Date.now()) {
    await DB(env).prepare("DELETE FROM api_tokens WHERE token_hash = ?").bind(tokenHash).run();
    return null;
  }
  return row.username;
}

/* ============================== 入口 ============================== */

const BUILD_VERSION = "v12-verify";

/*
 * 出错时也返回 HTTP 200，只把错误放进 JSON body：旧的 PHP 后端一直是这个行为，
 * 安卓 App 端见到 4xx/5xx 会直接抛 "HTTP xxx" 而丢掉具体错误信息。
 */
async function guard(env, fn) {
  if (!env.DB) {
    return json({ ok: false, msg: "后端未连接数据库：请在 Pages 项目 Settings → Functions → D1 database bindings 添加变量名 DB（并重新部署）", error: "DB_BINDING_MISSING" });
  }
  try {
    return await fn();
  } catch (e) {
    return json({ ok: false, msg: "服务器内部错误：" + (e && e.message ? e.message : String(e)), error: "INTERNAL" });
  }
}

export async function onRequestPost({ request, env }) {
  const path = new URL(request.url).pathname;
  if (path === "/api/verify") return guard(env, () => handleVerify(request, env));
  if (path === "/api/heartbeat") return guard(env, () => handleVerify(request, env, false));
  if (path === "/api/check") return guard(env, () => handleCheck(request, env));
  if (path === "/api/admin") return guard(env, () => handleAdmin(request, env));
  return json({ ok: false, msg: "未知接口：" + path, error: "NOT_FOUND" });
}
export async function onRequestGet({ request, env }) {
  const path = new URL(request.url).pathname;
  if (path === "/api/version") return json({ version: BUILD_VERSION });
  if (path === "/api/notice") return guard(env, () => handleNotice(request, env));
  if (path === "/api/admin") return guard(env, () => handleAdmin(request, env));
  return json({ ok: false, msg: "未知接口：" + path, error: "NOT_FOUND" });
}

/* ============================== 杂项 ============================== */

/**
 * /api/check 的 ok 响应带上 HMAC 签名：注入器在注入时把同一密钥写进产物，
 * 守卫校验签名。这样把配置指向自己的假服务器、直接回 {"status":"ok"} 就不管用了。
 * 应用没配密钥时维持旧行为（不签名），旧产物照常能用。
 */
async function signedOk(app, appId) {
  if (!app || !app.secret) return json({ status: "ok" });
  const ts = Math.floor(Date.now() / 1000);
  return json({ status: "ok", ts, sig: await hmacHex(app.secret, "ok|" + ts + "|" + appId) });
}
async function hmacHex(secret, msg) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const raw = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(msg));
  return [...new Uint8Array(raw)].map(b => b.toString(16).padStart(2, "0")).join("");
}
async function appSecret(env, appId) {
  if (!appId) return json({ ok: false, msg: "请选择应用" });
  const app = await DB(env).prepare("SELECT secret FROM apps WHERE app_id = ?").bind(appId).first();
  if (!app) return json({ ok: false, msg: "应用不存在" });
  let secret = app.secret || "";
  if (!secret) {
    secret = randomToken(16);
    await DB(env).prepare("UPDATE apps SET secret = ? WHERE app_id = ?").bind(secret, appId).run();
  }
  return json({ ok: true, secret });
}
async function digestHex(algo, bytes) {
  const buf = await crypto.subtle.digest(algo, bytes);
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, "0")).join("");
}
async function md5Hex(bytes) {
  try { return await digestHex("MD5", bytes); }
  catch (e) { return md5(bytes); }
}
