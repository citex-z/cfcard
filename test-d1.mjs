/**
 * D1 版本地逻辑测试：用 node:sqlite 模拟 Cloudflare D1 接口，跑真实 SQL。
 * 复用 R2 版同一套测试场景。
 */
import { DatabaseSync } from "node:sqlite";
import { createHash, createHmac } from "node:crypto";
import { onRequestPost, onRequestGet } from "./functions/api/[[route]].js";

/* ---- 模拟 D1：包住 node:sqlite ---- */
function mockD1() {
  const db = new DatabaseSync(":memory:");
  return {
    prepare(sql) {
      // node:sqlite: db.prepare(sql) → { run(...p), get(...p), all(...p) }
      const stmt = db.prepare(sql);
      return {
        bind(...params) {
          if (params.length > 100) throw new Error("D1 单条语句最多绑定 100 个参数");
          return {
            async first() {
              const row = stmt.get(...params);
              return row === undefined ? null : row;
            },
            async all() {
              return { results: stmt.all(...params) };
            },
            async run() {
              stmt.run(...params);
              return { success: true };
            },
          };
        },
        async first() { const r = stmt.get(); return r === undefined ? null : r; },
        async all() { return { results: stmt.all() }; },
        async run() { stmt.run(); return { success: true }; },
      };
    },
    async exec(sqlText) {
      // 真实 D1 的 exec() 只执行单条语句，分号分隔的多语句会报 incomplete input
      db.exec(sqlText);
      return { count: 0, duration: 0 };
    },
    async batch(statements) {
      // 严格跟真实 D1 一致：只接受 {sql, params} 对象
      for (const s of statements) {
        if (typeof s === "string" || !s || typeof s.sql !== "string") {
          throw new Error("Malformed input: should be {sql: string, params?: any[]} or an array of these query objects");
        }
        db.prepare(s.sql).run(...(s.params || []));
      }
      return [];
    },
  };
}

const env = { DB: mockD1() };
let pass = 0, fail = 0;
function check(name, cond) { cond ? (pass++, console.log("  ✓", name)) : (fail++, console.log("  ✗", name)); }

function adminReq(params) {
  const fd = new FormData();
  Object.entries(params).forEach(([k, v]) => fd.append(k, v));
  return new Request("https://x/api/admin", { method: "POST", body: fd });
}
function clientReq(path, params) {
  const fd = new FormData();
  Object.entries(params).forEach(([k, v]) => fd.append(k, v));
  return new Request("https://x" + path, { method: "POST", body: fd });
}
const j = async r => await r.json();

console.log("\n[1] 管理员初始化 & 登录");
import { hashPassword } from "./functions/lib/password.js";
const SCHEMA = `
CREATE TABLE admin (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, salt TEXT NOT NULL, created_at TEXT DEFAULT (datetime('now')));
CREATE TABLE apps (app_id TEXT PRIMARY KEY, app_name TEXT NOT NULL, status INTEGER DEFAULT 1, notice TEXT DEFAULT '', sig_md5 TEXT DEFAULT '', sig_sha1 TEXT DEFAULT '', sig_sha256 TEXT DEFAULT '', secret TEXT DEFAULT '', created_at TEXT DEFAULT (datetime('now')));
CREATE TABLE bindings (id INTEGER PRIMARY KEY AUTOINCREMENT, app_id TEXT NOT NULL DEFAULT '', card_key TEXT NOT NULL, device_id TEXT DEFAULT '', bind_date TEXT DEFAULT '', banned INTEGER DEFAULT 0, expiry_date TEXT NOT NULL, created_at TEXT DEFAULT (datetime('now')));
CREATE TABLE api_tokens (token_hash TEXT PRIMARY KEY, username TEXT NOT NULL, created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL);
CREATE INDEX idx_bindings_app ON bindings(app_id);
CREATE INDEX idx_bindings_key ON bindings(app_id, card_key);
`;
{
  // 手动建表（生产环境由 D1 控制台执行 建表.sql）
  await env.DB.exec(SCHEMA);
  const { salt, hash } = await hashPassword("admin123");
  await env.DB.prepare("INSERT INTO admin (username, password_hash, salt) VALUES (?, ?, ?)").bind("boss", hash, salt).run();
  const r = await j(await onRequestPost({ request: adminReq({ act: "login", username: "boss", password: "admin123" }), env }));
  check("正确密码登录成功", r.ok && r.token && r.username === "boss");
  global.TOKEN = r.token;
}
{
  const r = await j(await onRequestPost({ request: adminReq({ act: "login", username: "boss", password: "wrong" }), env }));
  check("错误密码被拒", r.ok === false);
}
{
  const r = await j(await onRequestPost({ request: adminReq({ act: "ping", token: global.TOKEN }), env }));
  check("token 有效 ping", r.ok && r.username === "boss");
}

console.log("\n[2] 应用管理");
let APPID;
{
  const r = await j(await onRequestPost({ request: adminReq({ act: "create_app", token: global.TOKEN, app_name: "测试游戏" }), env }));
  check("创建应用", r.ok && r.app_id.length === 12);
  APPID = r.app_id;
}
{
  const r = await j(await onRequestPost({ request: adminReq({ act: "apps", token: global.TOKEN }), env }));
  check("应用列表含新应用", r.ok && r.apps.length === 1 && r.apps[0].app_name === "测试游戏" && r.apps[0].card_count === 0);
}
{
  await onRequestPost({ request: adminReq({ act: "set_notice", token: global.TOKEN, app_id: APPID, notice: "欢迎测试" }), env });
  const n = await j(await onRequestGet({ request: new Request("https://x/api/notice?app_id=" + APPID), env }));
  check("公告接口返回", n.notice === "欢迎测试");
}

console.log("\n[3] 签名校验");
{
  const md5 = "d41d8cd98f00b204e9800998ecf8427e";
  const r = await j(await onRequestPost({ request: adminReq({ act: "set_signature", token: global.TOKEN, app_id: APPID, sig_md5: md5 }), env }));
  check("设置签名指纹", r.ok && r.sig_on);
  const c = await j(await onRequestPost({ request: clientReq("/api/check", { app_id: APPID, sig_cert: btoa("") }), env }));
  check("签名匹配 → ok", c.status === "ok");
  const c2 = await j(await onRequestPost({ request: clientReq("/api/check", { app_id: APPID, sig_cert: btoa("abc") }), env }));
  check("签名不匹配 → crack", c2.status === "crack");
}

console.log("\n[4] 卡密生成 & 验证绑定");
let KEY;
{
  const r = await j(await onRequestPost({ request: adminReq({ act: "generate_cards", token: global.TOKEN, app_id: APPID, expiry_date: "20991231", quantity: 5 }), env }));
  check("生成 5 张卡密", r.ok && r.keys.length === 5);
  KEY = r.keys[0];
}
{
  const r = await j(await onRequestPost({ request: clientReq("/api/verify", { app_id: APPID, card_key: KEY, device_id: "DEV-A" }), env }));
  check("首次验证绑定成功", r.status === "success" && r.message === "卡密绑定成功");
  const r2 = await j(await onRequestPost({ request: clientReq("/api/verify", { app_id: APPID, card_key: KEY, device_id: "DEV-A" }), env }));
  check("同设备验证成功", r2.status === "success" && r2.message === "验证成功");
  const r3 = await j(await onRequestPost({ request: clientReq("/api/verify", { app_id: APPID, card_key: KEY, device_id: "DEV-B" }), env }));
  check("换设备被拒", r3.status === "error" && /其他设备/.test(r3.message));
  const r4 = await j(await onRequestPost({ request: clientReq("/api/verify", { app_id: APPID, card_key: "NOPE123456", device_id: "DEV-A" }), env }));
  check("不存在的卡密", r4.status === "error");
}

console.log("\n[5] 关键字搜索（D1 LIKE）");
{
  const r = await j(await onRequestPost({ request: adminReq({ act: "cards", token: global.TOKEN, app_id: APPID, keyword: KEY.slice(0, 4) }), env }));
  check("按关键字搜到卡密", r.ok && r.cards.some(c => c.card_key === KEY));
  const r2 = await j(await onRequestPost({ request: adminReq({ act: "cards", token: global.TOKEN, keyword: "DEV-A" }), env }));
  check("按设备搜到卡密", r2.ok && r2.cards.some(c => c.device_id === "DEV-A"));
}

console.log("\n[6] 封禁 / 解绑 / 改期 / 删除 / 概览 / 封应用");
{
  await onRequestPost({ request: adminReq({ act: "ban_card", token: global.TOKEN, app_id: APPID, card_key: KEY }), env });
  const v = await j(await onRequestPost({ request: clientReq("/api/verify", { app_id: APPID, card_key: KEY, device_id: "DEV-A" }), env }));
  check("封禁后验证失败", v.status === "error" && /封禁/.test(v.message));
  await onRequestPost({ request: adminReq({ act: "unban_card", token: global.TOKEN, app_id: APPID, card_key: KEY }), env });
  await onRequestPost({ request: adminReq({ act: "unbind_card", token: global.TOKEN, app_id: APPID, card_key: KEY }), env });
  const v2 = await j(await onRequestPost({ request: clientReq("/api/verify", { app_id: APPID, card_key: KEY, device_id: "DEV-B" }), env }));
  check("解绑后可重新绑定", v2.status === "success");
  await onRequestPost({ request: adminReq({ act: "update_expiry", token: global.TOKEN, app_id: APPID, card_key: KEY, new_expiry: "20200101" }), env });
  const v3 = await j(await onRequestPost({ request: clientReq("/api/verify", { app_id: APPID, card_key: KEY, device_id: "DEV-B" }), env }));
  check("过期卡密验证失败", v3.status === "error" && /过期/.test(v3.message));

  const ov = await j(await onRequestPost({ request: adminReq({ act: "overview", token: global.TOKEN }), env }));
  check("概览统计", ov.ok && ov.stats.apps === 1 && ov.stats.cards === 5 && ov.stats.unbound === ov.stats.cards - ov.stats.bound);

  await onRequestPost({ request: adminReq({ act: "ban_app", token: global.TOKEN, app_id: APPID }), env });
  const v4 = await j(await onRequestPost({ request: clientReq("/api/verify", { app_id: APPID, card_key: KEY, device_id: "DEV-B" }), env }));
  check("应用封禁后验证失败", v4.status === "error" && /封禁/.test(v4.message));
  const n = await j(await onRequestGet({ request: new Request("https://x/api/notice?app_id=" + APPID), env }));
  check("应用封禁后无公告", n.notice === "");
}

console.log("\n[7] 大批量生成与并发绑定");
{
  const admin = async params => j(await onRequestPost({
    request: adminReq({ token: global.TOKEN, ...params }), env,
  }));
  const app = await admin({ act: "create_app", app_name: "并发回归测试" });
  const batch = await admin({ act: "generate_cards", app_id: app.app_id,
    expiry_date: "20991231", quantity: 100 });
  const keys = batch.keys || [];
  check("一次生成 100 张互不重复的卡密", batch.ok && keys.length === 100 && new Set(keys).size === 100);
  const list = await admin({ act: "cards", app_id: app.app_id });
  const cards = list.cards || [];
  const stored = new Set(cards.map(row => row.card_key));
  check("100 张卡密全部入库", cards.length === 100 && keys.length === 100 && keys.every(key => stored.has(key)));

  const verify = async (device_id, card_key = keys[0]) => j(await onRequestPost({
    request: clientReq("/api/verify", { app_id: app.app_id, card_key, device_id }), env,
  }));
  const devices = ["RACE-A", "RACE-B"];
  const results = await Promise.all(devices.map(device => verify(device)));
  const winners = results.map((row, i) => row.status === "success" ? i : -1).filter(i => i >= 0);
  check("两个设备并发首次绑定时恰好一个成功", winners.length === 1 &&
    results[winners[0]].message === "卡密绑定成功" && /其他设备/.test(results[1 - winners[0]].message));
  const final = await admin({ act: "cards", app_id: app.app_id, keyword: keys[0] });
  check("数据库最终绑定设备与成功方一致", winners.length === 1 &&
    final.cards?.find(row => row.card_key === keys[0])?.device_id === devices[winners[0]]);
  check("空设备 ID 不占用新卡密", (await verify(" ", keys[1])).message === "缺少设备ID");
}

console.log("\n[8] 心跳只校验，不绑定");
{
  const admin = async params => j(await onRequestPost({ request: adminReq({ token: global.TOKEN, ...params }), env }));
  const app = await admin({ act: "create_app", app_name: "心跳回归测试" });
  const app_id = app.app_id;
  const batch = await admin({ act: "generate_cards", app_id, expiry_date: "20991231", quantity: 2 });
  const [card_key, second] = batch.keys;
  const request = async (path, device_id, key = card_key) => j(await onRequestPost({
    request: clientReq(path, { app_id, card_key: key, device_id }), env,
  }));
  const heart = device => request("/api/heartbeat", device);
  check("未绑定卡不能通过心跳", (await heart("DEV-A")).message === "卡密未绑定，请重新验证");
  check("心跳未占用卡，首次验证仍能绑定", (await request("/api/verify", "DEV-B")).message === "卡密绑定成功");
  const valid = await heart("DEV-B");
  check("已绑定设备心跳通过并返回到期日", valid.status === "success" && valid.expiry_date === "2099-12-31");
  check("其他设备心跳被拒", (await heart("DEV-A")).message === "该卡密已绑定到其他设备");
  check("缺少设备号时心跳被拒", (await heart(" ")).message === "缺少设备ID");
  check("一卡一机不限制同一设备绑定另一张卡", (await request("/api/verify", "DEV-B", second)).status === "success");
  await admin({ act: "ban_card", app_id, card_key });
  check("卡密封禁后下一次心跳被拒", (await heart("DEV-B")).message === "卡密已被封禁");
  await admin({ act: "unban_card", app_id, card_key });
  await admin({ act: "update_expiry", app_id, card_key, new_expiry: "20200101" });
  check("过期卡密心跳被拒", (await heart("DEV-B")).message === "卡密已过期");
  await admin({ act: "update_expiry", app_id, card_key, new_expiry: "20991231" });
  await admin({ act: "unbind_card", app_id, card_key });
  check("管理员解绑后心跳不能恢复绑定", (await heart("DEV-B")).message === "卡密未绑定，请重新验证");
  await request("/api/verify", "DEV-B");
  await admin({ act: "ban_app", app_id });
  check("应用封禁后心跳被拒", (await heart("DEV-B")).message === "应用已被封禁");
}

console.log("\n[9] 日期校验与创建应用重试");
{
  const admin = async params => j(await onRequestPost({ request: adminReq({ token: global.TOKEN, ...params }), env }));
  const app = await admin({ act: "create_app", app_name: "日期校验测试" });
  const app_id = app.app_id;
  const bad = await admin({ act: "generate_cards", app_id, expiry_date: "20261399", quantity: 1 });
  check("不存在的日期（13 月 99 日）被拒绝", bad.ok === false && /日期/.test(bad.msg));
  const leap = await admin({ act: "generate_cards", app_id, expiry_date: "20240229", quantity: 1 });
  check("闰日 2024-02-29 可以生成", leap.ok === true && leap.keys.length === 1);
  const notLeap = await admin({ act: "generate_cards", app_id, expiry_date: "20230229", quantity: 1 });
  check("非闰年 2023-02-29 被拒绝", notLeap.ok === false);
  const formed = await admin({ act: "generate_cards", app_id, expiry_date: "2099-12-31", quantity: 1 });
  check("带横线的日期仍可用", formed.ok === true);
  const upd = await admin({ act: "update_expiry", app_id, card_key: formed.keys[0], new_expiry: "20990230" });
  check("改到期时间也拒绝不存在的日期", upd.ok === false && /日期/.test(upd.msg));
  const updOk = await admin({ act: "update_expiry", app_id, card_key: formed.keys[0], new_expiry: "20270228" });
  check("改到期时间为合法日期", updOk.ok === true);
  const a2 = await admin({ act: "create_app", app_name: "并发建应用 A" });
  const a3 = await admin({ act: "create_app", app_name: "并发建应用 B" });
  check("连续创建应用不互相覆盖", a2.ok && a3.ok && a2.app_id !== a3.app_id);
}

console.log("\n[10] /api/check 响应签名");
{
  const admin = async params => j(await onRequestPost({ request: adminReq({ token: global.TOKEN, ...params }), env }));
  const checkReq = async (app_id, cert) => j(await onRequestPost({ request: clientReq("/api/check", { app_id, sig_cert: cert }), env }));
  const app = await admin({ act: "create_app", app_name: "签名响应测试" });
  const app_id = app.app_id;
  const s1 = await admin({ act: "app_secret", app_id });
  check("生成应用密钥（32 位十六进制）", s1.ok === true && /^[0-9a-f]{32}$/.test(s1.secret || ""));
  const s2 = await admin({ act: "app_secret", app_id });
  check("重复获取密钥保持不变", s2.secret === s1.secret);

  const text = "signature-response-test";
  const cert = Buffer.from(text).toString("base64");
  const md5 = createHash("md5").update(text).digest("hex");
  await admin({ act: "set_signature", app_id, sig_md5: md5 });
  const hit = await checkReq(app_id, cert);
  const expect = createHmac("sha256", s1.secret).update("ok|" + hit.ts + "|" + app_id).digest("hex");
  check("ok 响应带有效 HMAC 签名", hit.status === "ok" && hit.sig === expect && hit.ts > 0);
  check("指纹不符仍判 crack", (await checkReq(app_id, Buffer.from("other").toString("base64"))).status === "crack");

  const plain = await admin({ act: "create_app", app_name: "未启用密钥的应用" });
  await admin({ act: "set_signature", app_id: plain.app_id, sig_md5: md5 });
  const unsigned = await checkReq(plain.app_id, cert);
  check("未取密钥的应用不签名（兼容旧客户端）", unsigned.status === "ok" && unsigned.sig === undefined);
}

console.log("\n[11] 时长生成 / 备注 / 批量 / 日志");
{
  const admin = async params => j(await onRequestPost({ request: adminReq({ token: global.TOKEN, ...params }), env }));
  const app = await admin({ act: "create_app", app_name: "功能测试" });
  const app_id = app.app_id;
  const dur = await admin({ act: "generate_cards", app_id, duration_days: 30, quantity: 3, note: "批次A" });
  check("按时长生成 3 张", dur.ok === true && dur.keys.length === 3);
  const d = new Date(); d.setDate(d.getDate() + 30);
  const p2 = n => String(n).padStart(2, "0");
  const exp = `${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())}`;
  let l = await admin({ act: "cards", app_id });
  check("时长卡激活前到期日为空（激活后起算）",
        l.cards.length === 3 && l.cards.every(c => c.duration_days === 30 && c.expiry_date === ""));
  check("备注写入", l.cards.every(c => c.note === "批次A"));
  const byNote = await admin({ act: "cards", app_id, keyword: "批次A" });
  check("按备注搜到", byNote.cards.length === 3);
  const note2 = await admin({ act: "set_card_note", app_id, card_key: dur.keys[0], note: "客户甲" });
  check("改单张备注", note2.ok === true && note2.note === "客户甲");

  const keys = dur.keys;
  check("批量封禁", (await admin({ act: "bulk_cards", app_id, op: "ban", keys: JSON.stringify(keys.slice(0, 2)) })).ok === true);
  l = await admin({ act: "cards", app_id });
  check("封禁状态生效", l.cards.filter(c => keys.slice(0, 2).includes(c.card_key)).every(c => c.banned === 1));
  check("批量解封", (await admin({ act: "bulk_cards", app_id, op: "unban", keys: JSON.stringify(keys.slice(0, 2)) })).ok === true);
  await j(await onRequestPost({ request: clientReq("/api/verify", { app_id, card_key: keys[1], device_id: "BULK-DEV" }), env }));
  check("批量解绑", (await admin({ act: "bulk_cards", app_id, op: "unbind", keys: JSON.stringify([keys[1]]) })).ok === true);
  l = await admin({ act: "cards", app_id });
  check("解绑后设备清空", l.cards.find(c => c.card_key === keys[1]).device_id === "");
  check("批量删除", (await admin({ act: "bulk_cards", app_id, op: "delete", keys: JSON.stringify([keys[2]]) })).ok === true);
  l = await admin({ act: "cards", app_id });
  check("删除后只剩 2 张", l.cards.length === 2);
  check("未知批量操作被拒", (await admin({ act: "bulk_cards", app_id, op: "nuke", keys: "[]" })).ok === false);

  await j(await onRequestPost({ request: clientReq("/api/verify", { app_id, card_key: "NOPE000000", device_id: "LOG-DEV" }), env }));
  const logs = await admin({ act: "logs", app_id, limit: 20 });
  check("验证日志有记录", logs.ok === true && logs.logs.length >= 2);
  check("日志含失败原因", logs.logs.some(x => x.message === "卡密不存在"));
  const byCard = await admin({ act: "logs", app_id, card_key: "NOPE000000" });
  check("按卡密查日志", byCard.logs.length === 1 && byCard.logs[0].device_id === "LOG-DEV");
}

console.log("\n[12] 卡密类型与激活起算");
{
  const admin = async params => j(await onRequestPost({ request: adminReq({ token: global.TOKEN, ...params }), env }));
  const verify = async (app_id, card_key, device_id) =>
    j(await onRequestPost({ request: clientReq("/api/verify", { app_id, card_key, device_id }), env }));
  const app = await admin({ act: "create_app", app_name: "卡密类型测试" });
  const app_id = app.app_id;
  const tomorrow = (() => { const d = new Date(); d.setDate(d.getDate() + 1);
    const p2 = n => String(n).padStart(2, "0");
    return `${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())}`; })();

  const day = await admin({ act: "generate_cards", app_id, card_type: "day", quantity: 1, note: "天卡" });
  check("生成天卡", day.ok === true && day.keys.length === 1);
  let l = await admin({ act: "cards", app_id });
  let c = l.cards[0];
  check("时长卡激活前没有到期日", c.duration_days === 1 && c.expiry_date === "" && c.activated_at === "");
  const v1 = await verify(app_id, day.keys[0], "TYPE-DEV");
  check("天卡首次验证即激活", v1.status === "success" && v1.expiry_date === tomorrow,
        JSON.stringify(v1));
  l = await admin({ act: "cards", app_id });
  c = l.cards[0];
  check("激活时间已记录", (c.activated_at || "").length > 0);
  const v2 = await verify(app_id, day.keys[0], "TYPE-DEV");
  check("同设备再次验证通过", v2.status === "success");

  const perm = await admin({ act: "generate_cards", app_id, card_type: "permanent", quantity: 1 });
  check("生成永久卡", perm.ok === true);
  l = await admin({ act: "cards", app_id, keyword: perm.keys[0] });
  c = l.cards[0];
  check("永久卡标记正确", c.duration_days === -1 && c.expiry_date === "9999-12-31");

  // 过期清理：日期卡（已过期）应删；未激活的时长卡不动
  const old = await admin({ act: "generate_cards", app_id, expiry_date: "20200101", quantity: 2 });
  check("生成已过期日期卡", old.ok === true);
  const keep = await admin({ act: "generate_cards", app_id, card_type: "month", quantity: 1 });
  check("生成未激活月卡", keep.ok === true);
  const del = await admin({ act: "bulk_cards", app_id, op: "delete_expired", keys: "[]" });
  check("一键清理过期卡密", del.ok === true, JSON.stringify(del));
  l = await admin({ act: "cards", app_id });
  const keysLeft = l.cards.map(x => x.card_key);
  check("过期日期卡已删除", old.keys.every(k => !keysLeft.includes(k)));
  check("未激活的时长卡保留", keysLeft.includes(keep.keys[0]) && keysLeft.includes(day.keys[0]));
  check("永久卡保留", keysLeft.includes(perm.keys[0]));
}

console.log("\n[13] 验证输入归一化与剩余天数");
{
  const admin = async params => j(await onRequestPost({ request: adminReq({ token: global.TOKEN, ...params }), env }));
  const verify = async (app_id, card_key, device_id) =>
    j(await onRequestPost({ request: clientReq("/api/verify", { app_id, card_key, device_id }), env }));
  const app = await admin({ act: "create_app", app_name: "归一化测试" });
  const app_id = app.app_id;
  const g = await admin({ act: "generate_cards", app_id, card_type: "day", quantity: 1 });
  const key = g.keys[0];
  check("大小写/空格/横线都能识别",
        (await verify(app_id, key.toLowerCase(), "NORM-A")).status === "success");
  // 换成已绑定设备后再试带横线的写法
  check("带横线写法仍能命中同一张卡",
        (await verify(app_id, " " + key.slice(0, 3) + "-" + key.slice(3) + " ", "NORM-A")).status === "success");
  const r = await verify(app_id, key, "NORM-A");
  check("成功响应带剩余天数", r.status === "success" && r.days_left === 1, JSON.stringify(r));
  const perm = await admin({ act: "generate_cards", app_id, card_type: "permanent", quantity: 1 });
  const rp = await verify(app_id, perm.keys[0], "NORM-B");
  check("永久卡剩余天数为 -1", rp.status === "success" && rp.days_left === -1, JSON.stringify(rp));
  const g2 = await admin({ act: "generate_cards", app_id, card_type: "day", quantity: 1 });
  check("超长设备号可正常绑定", (await verify(app_id, g2.keys[0], "D".repeat(300))).status === "success");
  const l4 = await admin({ act: "cards", app_id, keyword: g2.keys[0] });
  check("设备号入库前已截到 128 字", (l4.cards[0].device_id || "").length === 128);
}

console.log(`\n===== D1 结果: ${pass} 通过, ${fail} 失败 =====`);
process.exit(fail ? 1 : 0);
