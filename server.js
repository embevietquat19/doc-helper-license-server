// Doc Helper License Server 1.6.0 — server.js
// Express + SQLite (node:sqlite). Chạy: npm install && npm start.
// Deploy: Hostinger Business, Web App Node.js 24, Application root là thư
// mục gốc repo (xem README_DEPLOY.md).
// 1.1.0: license gắn EMAIL khách thay vì key rời — verify nhận {email}
// hoặc {key}; tạo license nhận email (trùng email đang còn thì 409).
// 1.2.0: license KHÔNG GIỚI HẠN (days = 0 → không hết hạn, maxDevices = 0
// → không giới hạn thiết bị); /api/verify trả thêm hạn mức còn lại
// (daysRemaining, deviceCount, maxDevices, unlimitedTime, unlimitedDevices).
// 1.3.0: sửa được thông tin khách (PATCH /api/admin/licenses/:id — số
// Zalo, ghi chú, hạn dùng, số thiết bị tối đa; lúc tạo cũng nhập được số
// Zalo); đăng nhập quản trị có rate-limit (mặc định 10 lần / 10 phút / IP)
// để mật khẩu yếu khó bị dò.
// 1.6.0: LICENSE HUB cho DigiMar / FBADS / DMOS / appos (xem
// README_SERVER.md + ke-hoach-tich-hop-license-hub.md): product mới,
// cột entitlement trên licenses, bảng hub_accounts / bulk_jobs /
// bulk_job_rows / hub_audit, POST /api/entitlements/verify(+verify-many)
// server-to-server bằng client secret riêng, admin CRUD entitlements,
// bulk dry-run/commit/jobs + tab "Cấp hàng loạt" trên /admin.
// Endpoint cũ /api/verify (doc-helper) và /api/flow/* không đổi.
// 1.5.0: HÀNG ĐỢI MUSE cho Blueberry Flow v0.2.3 (xem README_SERVER.md):
// bảng muse_tasks + POST /api/flow/muse-tasks, GET /api/flow/muse-tasks/:id,
// GET /api/flow/muse-tasks?status=pending, POST /api/flow/muse-tasks/:id/result.
// Endpoint license cũ (verify/consume) không đổi. CHƯA DEPLOY — chỉ code +
// test local, deploy sau khi user duyệt.
// 1.4.0: TÁCH THEO PRODUCT — thêm Blueberry Flow (xem README_SERVER.md):
// DB thêm product/plan/monthly_quota/used_this_month/month_key + bảng
// flow_usage; endpoint riêng POST /api/flow/verify, POST /api/flow/consume,
// GET /api/latest-flow, GET /api/flow/stats + CRUD admin
// /api/admin/flow/licenses (chỉ product='blueberry-flow'); /api/verify cũ
// giờ chỉ tìm product='doc-helper' nên license Flow không verify được ở
// đó và ngược lại. Endpoint cũ của Doc Helper + Blueberry giữ nguyên.
'use strict';
const crypto = require('node:crypto');
const express = require('express');
const path = require('node:path');
const db = require('./src/db');
const { normalizeKey, isValidKeyFormat, hashKey, makeLicense, normalizeEmail, isValidEmail, makeEmailLicense, isUnlimitedExpiry, daysRemaining, isUnlimitedDevices, UNLIMITED_EXPIRES_AT, FLOW_PLANS, isValidFlowPlan, makeFlowEmailLicense, HUB_PRODUCTS, HUB_APP_PRODUCTS, HUB_ROLES, isValidHubProduct, isValidHubAppProduct, isValidHubRole, isValidFbadsUsername, isValidRoleForProduct, parseClientSecrets } = require('./src/keys');
const { BULK_MAX_ROWS, HUB_BULK_PRODUCTS, hashInput, parseBulkCsv, validateBulkRow, dmosCsv, sampleBulkCsv } = require('./src/hub');

const PORT = process.env.PORT || 3001;
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const IS_PROD = process.env.NODE_ENV === 'production';
// 1.3.2: endpoint báo bản extension mới nhất (GET /api/latest-extension)
// — popup đọc file latest.json (bản mới + link tải GitHub Releases) để hiện
// banner "Đã có bản mới" cho khách đang dùng bản cũ. File đọc 1 lần lúc
// khởi động; đổi bản mới thì sửa latest.json rồi redeploy (hoặc restart).
// 1.3.3: thêm endpoint cho Blueberry ADS Block (GET /api/latest-blueberry,
// file latest-blueberry.json) + phục vụ file ZIP tại /downloads/ để
// popup của Blueberry tải bản mới. Cách phát hành bản Blueberry mới:
// tăng version trong manifest → đóng ZIP → copy ZIP vào thư mục
// downloads/ → sửa latest-blueberry.json → redeploy server.
const VERSION = '1.6.0';

const app = express();
app.use(express.json({ limit: '512kb' })); // 512kb: kết quả Muse trả về có thể dài (prompt + upstream + bài trả lời)
app.disable('x-powered-by');
// Hostinger chạy app sau 1 reverse proxy: tin proxy để req.ip là IP thật
// của khách (không có dòng này, mọi request đều mang IP của proxy và
// rate-limit /api/verify sẽ đếm chung 1 giỏ cho tất cả mọi người).
app.set('trust proxy', 1);

// ---------- Phiên quản trị bền vững (lưu trong DB, không còn trong RAM) ----------
// Token ngẫu nhiên 32 byte nằm trong cookie httpOnly; DB (bảng
// admin_sessions) chỉ lưu HASH SHA-256 của token — lộ DB cũng không dùng
// lại được phiên. Hạn 30 ngày TRƯỢT: còn sử dụng thì tự gia hạn thêm
// 30 ngày + refresh cookie, nhưng ghi DB tối đa 1 lần/giờ/phiên
// (throttle) để không ghi DB ở mọi request. Restart/redeploy KHÔNG còn
// đăng xuất admin. Lưu ý: phiên RAM của bản cũ không chuyển sang được,
// nên sau khi deploy bản này admin cần đăng nhập lại MỘT lần đầu.
const ADMIN_SESSION_TTL_MS = 30 * 24 * 60 * 60 * 1000; // 30 ngày
const ADMIN_SESSION_REFRESH_THROTTLE_MS = 60 * 60 * 1000; // ghi DB tối đa 1 lần/giờ/phiên
function hashAdminToken(token) {
  return crypto.createHash('sha256').update(String(token)).digest('hex');
}
function isSecureRequest(req) {
  if (IS_PROD || req.secure) return true;
  const proto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
  return proto === 'https';
}
function adminCookieOptions(req) {
  return {
    httpOnly: true,
    sameSite: 'lax',
    secure: isSecureRequest(req),
    maxAge: ADMIN_SESSION_TTL_MS,
    path: '/'
  };
}
function issueAdminToken(req, res) {
  const token = crypto.randomBytes(32).toString('hex');
  const now = Date.now();
  db.createAdminSession(hashAdminToken(token), now + ADMIN_SESSION_TTL_MS, now);
  res.cookie('admin_token', token, adminCookieOptions(req));
  return token;
}
function authenticateAdmin(req, res) {
  const cookieToken = req.cookies?.admin_token;
  const token = cookieToken || req.headers['x-admin-token'];
  if (!token || typeof token !== 'string') return false;
  const tokenHash = hashAdminToken(token);
  const session = db.getAdminSession(tokenHash);
  if (!session) return false;
  const now = Date.now();
  if (session.expiresAt <= now) { db.deleteAdminSession(tokenHash); return false; }
  // Gia hạn trượt khi đã quá throttle kể từ lần ghi DB gần nhất.
  if (now - session.lastSeenAt >= ADMIN_SESSION_REFRESH_THROTTLE_MS) {
    const extended = db.touchAdminSession(tokenHash, now + ADMIN_SESSION_TTL_MS, now);
    // Chỉ refresh cookie khi phiên đến từ cookie (header x-admin-token
    // cho script thì không cần — và không nên — set cookie).
    if (extended && cookieToken) {
      res.cookie('admin_token', token, adminCookieOptions(req));
    }
  }
  return true;
}
// Cookie parser tối giản (không thêm dependency)
app.use((req, res, next) => {
  req.cookies = {};
  const raw = req.headers.cookie;
  if (raw) {
    for (const part of raw.split(';')) {
      const i = part.indexOf('=');
      if (i > 0) req.cookies[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
    }
  }
  next();
});

// Chống CSRF cơ bản cho API đổi dữ liệu: Origin (nếu có) phải cùng host.
function sameOrigin(req, res, next) {
  const origin = req.headers.origin;
  if (origin) {
    try {
      const o = new URL(origin);
      const h = (req.headers.host || '').split(':')[0];
      if (o.hostname !== h && o.hostname !== 'localhost') {
        return res.status(403).json({ ok: false, error: 'forbidden_origin' });
      }
    } catch { return res.status(403).json({ ok: false, error: 'bad_origin' }); }
  }
  next();
}

// ---------- Rate-limit cho /api/admin/login: 10 lần / 10 phút / IP ----------
// Đăng nhập quản trị trước đây không có giới hạn — mật khẩu yếu có thể bị
// dò. Giới hạn chỉnh được qua biến môi trường (để test đặt nhỏ lại).
const LOGIN_RATE_LIMIT_MAX = Number(process.env.LOGIN_RATE_LIMIT_MAX) || 10;
const LOGIN_RATE_LIMIT_WINDOW_MS = Number(process.env.LOGIN_RATE_LIMIT_WINDOW_MS) || 10 * 60 * 1000;
const loginHits = new Map(); // ip -> [timestamps]
function loginRateLimit(req, res, next) {
  const ip = req.ip || req.socket.remoteAddress || 'unknown';
  const now = Date.now();
  const list = (loginHits.get(ip) || []).filter((t) => now - t < LOGIN_RATE_LIMIT_WINDOW_MS);
  if (list.length >= LOGIN_RATE_LIMIT_MAX) {
    return res.status(429).json({ ok: false, error: 'rate_limited', retryAfterSeconds: Math.ceil(LOGIN_RATE_LIMIT_WINDOW_MS / 1000) });
  }
  list.push(now);
  loginHits.set(ip, list);
  next();
}

// ---------- Rate-limit cho /api/verify: theo từng email/key + theo IP ----------
// Trước đây chỉ giới hạn theo IP (60 lần / 10 phút / IP), nhưng sau CDN của
// Hostinger IP thật bị che nên giới hạn này không chặn được gì (đợt kiểm tra
// ~780 lượt gọi vẫn lọt hết). Giờ siết theo từng "chứng chỉ" — email hoặc
// key — vì đó mới là thứ kẻ dò key/email nhắm tới: mỗi email/key chỉ được
// 30 lần kiểm tra / 10 phút (người dùng thật chỉ kiểm tra vài lần/ngày,
// popup còn cache 1 giờ nên 30 là thừa). Giới hạn theo IP vẫn giữ làm lớp
// chặn thô phía sau (60/10 phút). Cả 2 đều chỉnh được qua biến môi trường
// (để test đặt nhỏ lại).
const VERIFY_RATE_LIMIT_MAX = Number(process.env.VERIFY_RATE_LIMIT_MAX) || 30;
const VERIFY_RATE_LIMIT_WINDOW_MS = Number(process.env.VERIFY_RATE_LIMIT_WINDOW_MS) || 10 * 60 * 1000;
const verifyHits = new Map(); // ip -> [timestamps]
const verifyCredHits = new Map(); // 'email:x' | 'key:<hash>' | 'anon:<ip>' -> [timestamps]
function verifyRateLimit(req, res, next) {
  const ip = req.ip || req.socket.remoteAddress || 'unknown';
  const now = Date.now();
  const windowMs = VERIFY_RATE_LIMIT_WINDOW_MS;
  // Khóa theo chứng chỉ: email chuẩn hoá, hoặc băm SHA-256 của key (không
  // lưu key thô trong bộ nhớ), hoặc IP nếu không có cả hai.
  const rawEmail = typeof req.body?.email === 'string' ? req.body.email : '';
  const rawKey = typeof req.body?.key === 'string' ? req.body.key : '';
  let credKey = 'anon:' + ip;
  if (isValidEmail(rawEmail)) credKey = 'email:' + normalizeEmail(rawEmail);
  else if (isValidKeyFormat(rawKey)) credKey = 'key:' + hashKey(normalizeKey(rawKey));
  const credList = (verifyCredHits.get(credKey) || []).filter((t) => now - t < windowMs);
  if (credList.length >= VERIFY_RATE_LIMIT_MAX) {
    return res.status(429).json({ ok: false, error: 'rate_limited', retryAfterSeconds: Math.ceil(windowMs / 1000) });
  }
  credList.push(now);
  verifyCredHits.set(credKey, credList);
  const list = (verifyHits.get(ip) || []).filter((t) => now - t < windowMs);
  if (list.length >= 60) {
    return res.status(429).json({ ok: false, error: 'rate_limited', retryAfterSeconds: 600 });
  }
  list.push(now);
  verifyHits.set(ip, list);
  next();
}

// ---------- Rate-limit cho /api/flow/consume ----------
// Consume gọi theo từng task (1 batch có thể là hàng chục task trong vài
// phút) nên giới hạn nới hơn verify: 300 lần / 10 phút / chứng chỉ
// (đủ cho gói Pro 300/tháng chạy dồn 1 batch), 600 lần / 10 phút / IP.
const FLOW_CONSUME_RATE_LIMIT_MAX = Number(process.env.FLOW_CONSUME_RATE_LIMIT_MAX) || 300;
const FLOW_CONSUME_RATE_LIMIT_WINDOW_MS = Number(process.env.FLOW_CONSUME_RATE_LIMIT_WINDOW_MS) || 10 * 60 * 1000;
const flowConsumeCredHits = new Map();
const flowConsumeIpHits = new Map();
function flowConsumeRateLimit(req, res, next) {
  const ip = req.ip || req.socket.remoteAddress || 'unknown';
  const now = Date.now();
  const windowMs = FLOW_CONSUME_RATE_LIMIT_WINDOW_MS;
  const rawEmail = typeof req.body?.email === 'string' ? req.body.email : '';
  const rawKey = typeof req.body?.key === 'string' ? req.body.key : '';
  let credKey = 'anon:' + ip;
  if (isValidEmail(rawEmail)) credKey = 'email:' + normalizeEmail(rawEmail);
  else if (isValidKeyFormat(rawKey)) credKey = 'key:' + hashKey(normalizeKey(rawKey));
  const credList = (flowConsumeCredHits.get(credKey) || []).filter((t) => now - t < windowMs);
  if (credList.length >= FLOW_CONSUME_RATE_LIMIT_MAX) {
    return res.status(429).json({ ok: false, error: 'rate_limited', retryAfterSeconds: Math.ceil(windowMs / 1000) });
  }
  credList.push(now);
  flowConsumeCredHits.set(credKey, credList);
  const list = (flowConsumeIpHits.get(ip) || []).filter((t) => now - t < windowMs);
  if (list.length >= 600) {
    return res.status(429).json({ ok: false, error: 'rate_limited', retryAfterSeconds: 600 });
  }
  list.push(now);
  flowConsumeIpHits.set(ip, list);
  next();
}

// ---------- License Hub (1.6.0): auth server-to-server + rate-limit ----------
// Mỗi client (DigiMar, FBADS, ...) có secret riêng trong env
// LICENSE_CLIENT_SECRETS (JSON hoặc "id:secret,id:secret"). Secret không
// bao giờ xuất hiện trong response/log. Chưa cấu hình secret nào thì
// endpoint entitlements trả 503 (fail-closed) thay vì cho qua.
const CLIENT_SECRETS = parseClientSecrets(process.env.LICENSE_CLIENT_SECRETS || '');
function clientAuth(req, res, next) {
  if (!Object.keys(CLIENT_SECRETS).length) {
    return res.status(503).json({ ok: false, error: 'client_auth_not_configured' });
  }
  const m = /^Bearer\s+(.+)$/.exec(String(req.headers.authorization || ''));
  const presented = m ? m[1].trim() : '';
  if (!presented) return res.status(401).json({ ok: false, error: 'unauthorized_client' });
  const presentedBuf = Buffer.from(presented);
  for (const [clientId, secret] of Object.entries(CLIENT_SECRETS)) {
    const secretBuf = Buffer.from(secret);
    if (presentedBuf.length === secretBuf.length && crypto.timingSafeEqual(presentedBuf, secretBuf)) {
      req.clientId = clientId;
      return next();
    }
  }
  return res.status(401).json({ ok: false, error: 'unauthorized_client' });
}

// Rate-limit chung dạng (max, window, keyFn). Dùng cho entitlements + bulk.
function makeRateLimiter(max, windowMs, keyFn) {
  const hits = new Map();
  return (req, res, next) => {
    const now = Date.now();
    const key = keyFn(req);
    const list = (hits.get(key) || []).filter((t) => now - t < windowMs);
    if (list.length >= max) {
      return res.status(429).json({ ok: false, error: 'rate_limited', retryAfterSeconds: Math.ceil(windowMs / 1000) });
    }
    list.push(now);
    hits.set(key, list);
    next();
  };
}
const ENT_VERIFY_MAX = Number(process.env.ENT_VERIFY_RATE_LIMIT_MAX) || 30;
const ENT_VERIFY_WINDOW_MS = Number(process.env.ENT_VERIFY_RATE_LIMIT_WINDOW_MS) || 10 * 60 * 1000;
const entVerifyRateLimit = makeRateLimiter(ENT_VERIFY_MAX, ENT_VERIFY_WINDOW_MS,
  (req) => 'ent:' + normalizeEmail(typeof req.body?.email === 'string' ? req.body.email : '') + ':' + String(req.body?.product || ''));
const entVerifyIpRateLimit = makeRateLimiter(600, ENT_VERIFY_WINDOW_MS, (req) => 'ent-ip:' + (req.ip || 'unknown'));
const entVerifyManyRateLimit = makeRateLimiter(10, 10 * 60 * 1000, (req) => 'ent-many:' + (req.clientId || 'unknown'));
const bulkDryRunRateLimit = makeRateLimiter(Number(process.env.BULK_DRYRUN_RATE_LIMIT_MAX) || 20, 60 * 60 * 1000, (req) => 'bulk-dry:' + (req.ip || 'unknown'));
const bulkCommitRateLimit = makeRateLimiter(Number(process.env.BULK_COMMIT_RATE_LIMIT_MAX) || 5, 60 * 60 * 1000, (req) => 'bulk-commit:' + (req.ip || 'unknown'));

// ---------- Trang trạng thái + trang quản trị ----------
app.get('/', (req, res) => {
  res.json({ ok: true, service: 'doc-helper-license', version: VERSION });
});
// Bản extension mới nhất cho popup báo update (file latest.json ở gốc repo).
// Không cần đăng nhập; extension gọi khi mở popup (cache 6 giờ phía client).
let LATEST_EXTENSION = null;
try {
  const raw = require('node:fs').readFileSync(path.join(__dirname, 'latest.json'), 'utf8');
  const parsed = JSON.parse(raw);
  if (parsed && typeof parsed.version === 'string' && typeof parsed.url === 'string') {
    LATEST_EXTENSION = { version: parsed.version, url: parsed.url, notes: typeof parsed.notes === 'string' ? parsed.notes : '' };
    if (typeof parsed.sha256 === 'string') LATEST_EXTENSION.sha256 = parsed.sha256;
    if (typeof parsed.minVersion === 'string') LATEST_EXTENSION.minVersion = parsed.minVersion;
  }
} catch (e) { LATEST_EXTENSION = null; }
app.get('/api/latest-extension', (req, res) => {
  if (!LATEST_EXTENSION) return res.status(404).json({ ok: false, error: 'no_update_info' });
  res.json({ ok: true, ...LATEST_EXTENSION });
});
let EXTENSION_CONFIG = null;
try {
  const parsed = JSON.parse(require('node:fs').readFileSync(path.join(__dirname, 'extension-config.json'), 'utf8'));
  if (parsed && parsed.ok === true && parsed.canva && typeof parsed.canva === 'object') EXTENSION_CONFIG = parsed;
} catch (e) { EXTENSION_CONFIG = null; }
app.get('/api/extension-config', (req, res) => {
  if (!EXTENSION_CONFIG) return res.status(404).json({ ok: false, error: 'no_config' });
  res.json(EXTENSION_CONFIG);
});
// Bản Blueberry ADS Block mới nhất cho popup của Blueberry báo update
// (file latest-blueberry.json ở cùng thư mục; ZIP bản mới nằm trong
// thư mục downloads/ và được phục vụ tại /downloads/<file>.zip).
let LATEST_BLUEBERRY = null;
try {
  const rawBb = require('node:fs').readFileSync(path.join(__dirname, 'latest-blueberry.json'), 'utf8');
  const parsedBb = JSON.parse(rawBb);
  if (parsedBb && typeof parsedBb.version === 'string' && typeof parsedBb.url === 'string') {
    LATEST_BLUEBERRY = { version: parsedBb.version, url: parsedBb.url, notes: typeof parsedBb.notes === 'string' ? parsedBb.notes : '' };
  }
} catch (e) { LATEST_BLUEBERRY = null; }
app.get('/api/latest-blueberry', (req, res) => {
  if (!LATEST_BLUEBERRY) return res.status(404).json({ ok: false, error: 'no_update_info' });
  res.json({ ok: true, ...LATEST_BLUEBERRY });
});
// 1.4.0: bản Blueberry Flow mới nhất (file latest-flow.json ở cùng thư
// mục; ZIP bản mới nằm trong thư mục downloads/, phục vụ tại
// /downloads/<file>.zip). Cách phát hành giống Blueberry: tăng version
// trong manifest → đóng ZIP → copy ZIP vào downloads/ → sửa
// latest-flow.json → redeploy server.
let LATEST_FLOW = null;
try {
  const rawFlow = require('node:fs').readFileSync(path.join(__dirname, 'latest-flow.json'), 'utf8');
  const parsedFlow = JSON.parse(rawFlow);
  if (parsedFlow && typeof parsedFlow.version === 'string' && typeof parsedFlow.url === 'string') {
    LATEST_FLOW = { version: parsedFlow.version, url: parsedFlow.url, notes: typeof parsedFlow.notes === 'string' ? parsedFlow.notes : '' };
  }
} catch (e) { LATEST_FLOW = null; }
app.get('/api/latest-flow', (req, res) => {
  if (!LATEST_FLOW) return res.status(404).json({ ok: false, error: 'no_update_info' });
  res.json({ ok: true, ...LATEST_FLOW });
});
app.use('/downloads', express.static(path.join(__dirname, 'downloads')));
app.get('/admin', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'admin.html'));
});
app.use('/admin-static', express.static(path.join(__dirname, 'public')));

// ---------- API công khai: extension gọi để kiểm tra key/email ----------
// Body: { key, deviceId } hoặc { email, deviceId } — email được ưu tiên
// nếu gửi cả hai. Email chuẩn hoá thường trước khi tra cứu.
app.post('/api/verify', verifyRateLimit, (req, res) => {
  const rawKey = typeof req.body?.key === 'string' ? req.body.key : '';
  const rawEmail = typeof req.body?.email === 'string' ? req.body.email : '';
  const deviceId = typeof req.body?.deviceId === 'string'
    ? req.body.deviceId.replace(/[^A-Za-z0-9_-]/g, '').slice(0, 128)
    : '';
  if (!deviceId) {
    return res.json({ ok: true, valid: false, reason: 'invalid' });
  }
  let lic = null;
  let type = null;
  // 1.4.0: /api/verify chỉ phục vụ Doc Helper — tìm đúng product.
  if (isValidEmail(rawEmail)) {
    lic = db.findLicenseByEmail(normalizeEmail(rawEmail), 'doc-helper');
    type = 'email';
  } else if (isValidKeyFormat(rawKey)) {
    const key = normalizeKey(rawKey);
    lic = db.findLicenseByHash(hashKey(key), 'doc-helper');
    type = 'key';
  }
  if (!lic) return res.json({ ok: true, valid: false, reason: 'invalid' });
  if (lic.revoked) {
    return res.json({ ok: true, valid: false, reason: 'revoked', expiresAt: lic.expiresAt, type });
  }
  if (lic.expiresAt <= Date.now()) {
    return res.json({ ok: true, valid: false, reason: 'expired', expiresAt: lic.expiresAt, type });
  }
  const touch = db.touchDeviceByLicenseId(lic.id, deviceId);
  if (!touch.ok && touch.reason === 'device_limit') {
    return res.json({
      ok: true, valid: false, reason: 'device_limit', type,
      expiresAt: lic.expiresAt, deviceCount: touch.deviceCount, maxDevices: lic.maxDevices
    });
  }
  // Hạn mức còn lại: daysRemaining null = không giới hạn thời gian;
  // maxDevices 0 = không giới hạn thiết bị. expiresAt trả null khi không
  // giới hạn (bên trong DB lưu mốc 31/12/9999).
  const unlimitedTime = isUnlimitedExpiry(lic.expiresAt);
  const unlimitedDevices = isUnlimitedDevices(lic.maxDevices);
  return res.json({
    ok: true, valid: true, type,
    expiresAt: unlimitedTime ? null : lic.expiresAt,
    expiresAtISO: unlimitedTime ? null : new Date(lic.expiresAt).toISOString(),
    daysRemaining: daysRemaining(lic.expiresAt),
    unlimitedTime,
    unlimitedDevices,
    deviceCount: touch.deviceCount, maxDevices: lic.maxDevices
  });
});

// ---------- API công khai: Blueberry Flow (1.4.0) ----------
// TÌM LICENSE FLOW THEO EMAIL HOẶC KEY — CHỈ product='blueberry-flow'.
// License Doc Helper (cùng email) KHÔNG verify được ở đây và ngược lại.
// Body: { key, deviceId } hoặc { email, deviceId } — email ưu tiên.
// Trả: { ok, valid, reason?, plan, expiresAt, daysRemaining,
//        monthlyQuota (null = VIP không giới hạn), usedThisMonth,
//        remaining (null = không giới hạn), monthKey }
function findFlowLicense(req) {
  const rawKey = typeof req.body?.key === 'string' ? req.body.key : '';
  const rawEmail = typeof req.body?.email === 'string' ? req.body.email : '';
  if (isValidEmail(rawEmail)) return { lic: db.findLicenseByEmail(normalizeEmail(rawEmail), 'blueberry-flow'), type: 'email' };
  if (isValidKeyFormat(rawKey)) return { lic: db.findLicenseByHash(hashKey(normalizeKey(rawKey)), 'blueberry-flow'), type: 'key' };
  return { lic: null, type: null };
}
function flowLicensePayload(lic, type) {
  const quota = lic.monthlyQuota; // null = VIP không giới hạn
  const remaining = quota === null ? null : Math.max(0, quota - lic.usedThisMonth);
  return {
    ok: true, valid: true, type,
    plan: lic.plan || 'free',
    expiresAt: isUnlimitedExpiry(lic.expiresAt) ? null : lic.expiresAt,
    expiresAtISO: isUnlimitedExpiry(lic.expiresAt) ? null : new Date(lic.expiresAt).toISOString(),
    daysRemaining: daysRemaining(lic.expiresAt),
    unlimitedTime: isUnlimitedExpiry(lic.expiresAt),
    monthlyQuota: quota,
    usedThisMonth: lic.usedThisMonth,
    remaining,
    monthKey: lic.monthKey
  };
}
function cleanDeviceId(req) {
  const d = typeof req.body?.deviceId === 'string' ? req.body.deviceId : '';
  return d.replace(/[^A-Za-z0-9_-]/g, '').slice(0, 128);
}

app.post('/api/flow/verify', verifyRateLimit, (req, res) => {
  const { lic, type } = findFlowLicense(req);
  if (!lic) return res.json({ ok: true, valid: false, reason: 'invalid' });
  if (lic.revoked) return res.json({ ok: true, valid: false, reason: 'revoked', expiresAt: lic.expiresAt, plan: lic.plan });
  if (lic.expiresAt <= Date.now()) return res.json({ ok: true, valid: false, reason: 'expired', expiresAt: lic.expiresAt, plan: lic.plan });
  const deviceId = cleanDeviceId(req);
  if (deviceId) db.touchDeviceByLicenseId(lic.id, deviceId);
  const quota = lic.monthlyQuota;
  if (quota !== null && lic.usedThisMonth >= quota) {
    return res.json({ ok: true, valid: false, reason: 'quota_exceeded', plan: lic.plan, monthlyQuota: quota, usedThisMonth: lic.usedThisMonth, remaining: 0, monthKey: lic.monthKey });
  }
  return res.json(flowLicensePayload(lic, type));
});

// Trừ quota: body { key|email, deviceId, units (1 text/ảnh, 5 video),
// kind ('text'|'image'|'video') }. Trừ xong mới tính tiền — extension
// gọi SAU MỖI TASK HOÀN THÀNH, không gọi trước khi chạy.
app.post('/api/flow/consume', flowConsumeRateLimit, (req, res) => {
  const { lic } = findFlowLicense(req);
  if (!lic) return res.json({ ok: true, valid: false, reason: 'invalid' });
  const units = Number(req.body?.units);
  if (!Number.isFinite(units) || units < 1 || units > 5) {
    return res.status(400).json({ ok: false, error: 'bad_units' });
  }
  const kind = typeof req.body?.kind === 'string' ? req.body.kind.slice(0, 20) : '';
  const deviceId = cleanDeviceId(req);
  const result = db.consumeFlowQuota(lic.id, Math.floor(units), deviceId, kind);
  if (!result.ok) {
    return res.json({ ok: true, valid: false, reason: result.reason, plan: lic.plan, monthlyQuota: lic.monthlyQuota, usedThisMonth: result.license ? result.license.usedThisMonth : lic.usedThisMonth, remaining: result.remaining !== undefined ? result.remaining : null, monthKey: lic.monthKey });
  }
  return res.json({ ok: true, valid: true, plan: result.license.plan, monthlyQuota: result.license.monthlyQuota, usedThisMonth: result.license.usedThisMonth, remaining: result.remaining, monthKey: result.license.monthKey });
});

// ---------- License Hub: verify entitlement chung (1.6.0) ----------
// Server-to-server: client gửi Authorization: Bearer <client-secret>.
// Chỉ phục vụ product học tập (digimar/fbads/dmos/appos); Doc Helper dùng
// /api/verify cũ, Flow dùng /api/flow/* — không đổi.
// POST /api/entitlements/verify {email, product, deviceId?}
//   valid -> {ok, valid:true, product, email, role, cohortId, cohortName,
//             expiresAt(+ISO), daysRemaining, unlimitedTime,
//             unlimitedDevices, deviceCount, maxDevices, fbadsUsername}
//   không hợp lệ -> {ok, valid:false, reason:
//             no_entitlement | revoked | expired | device_limit}
// POST /api/entitlements/verify-many {email, products:[...max 10]}
//   -> {ok, email, entitlements:{product: {valid, reason?, role?, ...}}}
function entitlementResult(lic, product, email, deviceId) {
  if (!lic) return { ok: true, valid: false, reason: 'no_entitlement', product, email };
  if (lic.revoked) {
    return { ok: true, valid: false, reason: 'revoked', product, email, expiresAt: lic.expiresAt };
  }
  if (lic.expiresAt <= Date.now()) {
    return { ok: true, valid: false, reason: 'expired', product, email, expiresAt: lic.expiresAt };
  }
  let deviceCount = null;
  if (deviceId) {
    const touch = db.touchDeviceByLicenseId(lic.id, deviceId);
    if (!touch.ok && touch.reason === 'device_limit') {
      return { ok: true, valid: false, reason: 'device_limit', product, email, expiresAt: lic.expiresAt, deviceCount: touch.deviceCount, maxDevices: lic.maxDevices };
    }
    deviceCount = touch.deviceCount;
  }
  const unlimitedTime = isUnlimitedExpiry(lic.expiresAt);
  const unlimitedDevices = isUnlimitedDevices(lic.maxDevices);
  return {
    ok: true, valid: true, product, email,
    role: lic.role, cohortId: lic.cohortId, cohortName: lic.cohortName,
    expiresAt: unlimitedTime ? null : lic.expiresAt,
    expiresAtISO: unlimitedTime ? null : new Date(lic.expiresAt).toISOString(),
    daysRemaining: daysRemaining(lic.expiresAt),
    unlimitedTime, unlimitedDevices,
    deviceCount, maxDevices: lic.maxDevices,
    fbadsUsername: lic.fbadsUsername || ''
  };
}

app.post('/api/entitlements/verify', clientAuth, entVerifyRateLimit, entVerifyIpRateLimit, (req, res) => {
  const rawEmail = typeof req.body?.email === 'string' ? req.body.email : '';
  const product = typeof req.body?.product === 'string' ? req.body.product.trim() : '';
  if (!isValidEmail(rawEmail)) return res.status(400).json({ ok: false, error: 'bad_email' });
  if (!isValidHubAppProduct(product)) {
    return res.status(400).json({ ok: false, error: 'bad_product', detail: 'product phải là digimar | fbads | dmos | appos (Doc Helper dùng /api/verify, Flow dùng /api/flow/verify)' });
  }
  const email = normalizeEmail(rawEmail);
  const deviceId = cleanDeviceId(req);
  const lic = db.findLicenseByEmail(email, product);
  return res.json(entitlementResult(lic, product, email, deviceId));
});

app.post('/api/entitlements/verify-many', clientAuth, entVerifyManyRateLimit, (req, res) => {
  const rawEmail = typeof req.body?.email === 'string' ? req.body.email : '';
  const products = Array.isArray(req.body?.products) ? req.body.products : [];
  if (!isValidEmail(rawEmail)) return res.status(400).json({ ok: false, error: 'bad_email' });
  if (!products.length || products.length > 10) {
    return res.status(400).json({ ok: false, error: 'bad_products', detail: 'products là mảng 1–10 product' });
  }
  const email = normalizeEmail(rawEmail);
  const deviceId = cleanDeviceId(req);
  const entitlements = {};
  for (const p of products) {
    const product = String(p || '').trim();
    if (!isValidHubAppProduct(product)) {
      entitlements[product || '?'] = { valid: false, reason: 'invalid_product' };
      continue;
    }
    entitlements[product] = entitlementResult(db.findLicenseByEmail(email, product), product, email, deviceId);
  }
  return res.json({ ok: true, email, entitlements });
});

// ---------- Hàng đợi Muse (1.5.0, Blueberry Flow v0.2.3) ----------
// Luồng đồng bộ: extension giao việc -> POST /api/flow/muse-tasks (pending)
// -> Muse phía chat poll GET /api/flow/muse-tasks?status=pending, làm xong
// -> POST /api/flow/muse-tasks/:id/result -> extension poll GET /:id thấy
// done và lấy resultText về làm kết quả task, chuyền downstream như node
// thường. Extension poll mỗi 10s, hết 10 phút chưa có kết quả thì tự
// chuyển sang fallback paste-back (không chờ server nữa).
// LƯU Ý BẢO MẬT: queue này không có auth riêng (theo thiết kế v0.2.3) —
// id là chuỗi ngẫu nhiên không đoán được, chỉ dùng cho tài khoản của user.
// Không dùng để nhận việc từ người lạ; sau khi deploy cần theo dõi bảng
// muse_tasks trên /admin.
function museTaskId() {
  return 'mt_' + Date.now().toString(36) + crypto.randomBytes(8).toString('hex');
}
function cleanMuseStr(v, max) {
  return typeof v === 'string' ? v.slice(0, max) : '';
}
app.post('/api/flow/muse-tasks', (req, res) => {
  const taskId = cleanMuseStr(req.body?.taskId, 128);
  const prompt = cleanMuseStr(req.body?.prompt, 20000);
  if (!taskId || !prompt.trim()) {
    return res.status(400).json({ ok: false, error: 'bad_task', detail: 'taskId và prompt (không rỗng) là bắt buộc' });
  }
  // Idempotency: giao lại cùng taskId khi còn pending -> trả bản cũ.
  const existing = db.findPendingMuseTaskByTaskId(taskId);
  if (existing) return res.json({ ok: true, ...existing, deduped: true });
  const task = db.createMuseTask({
    id: museTaskId(),
    taskId,
    workflowId: cleanMuseStr(req.body?.workflowId, 128),
    email: cleanMuseStr(req.body?.email, 200),
    deviceId: cleanDeviceId(req),
    prompt,
    upstreamText: cleanMuseStr(req.body?.upstreamText, 20000),
  });
  res.json({ ok: true, ...task });
});
app.get('/api/flow/muse-tasks/:id', (req, res) => {
  const task = db.getMuseTask(String(req.params.id || '').slice(0, 128));
  if (!task) return res.status(404).json({ ok: false, error: 'not_found' });
  res.json({ ok: true, ...task });
});
app.get('/api/flow/muse-tasks', (req, res) => {
  const status = typeof req.query.status === 'string' ? req.query.status.slice(0, 20) : '';
  if (status && status !== 'pending' && status !== 'done' && status !== 'failed') {
    return res.status(400).json({ ok: false, error: 'bad_status' });
  }
  const limit = req.query.limit ? Number(req.query.limit) : 100;
  res.json({ ok: true, tasks: db.listMuseTasks(status || null, limit), counts: db.countMuseTasksByStatus() });
});
app.post('/api/flow/muse-tasks/:id/result', (req, res) => {
  const id = String(req.params.id || '').slice(0, 128);
  const resultText = typeof req.body?.resultText === 'string' ? req.body.resultText
    : (typeof req.body?.result === 'string' ? req.body.result : '');
  if (!resultText.trim()) {
    return res.status(400).json({ ok: false, error: 'bad_result', detail: 'resultText (không rỗng) là bắt buộc' });
  }
  const r = db.completeMuseTask(id, resultText.slice(0, 200000));
  if (!r.ok && r.reason === 'not_found') return res.status(404).json({ ok: false, error: 'not_found' });
  if (!r.ok && r.reason === 'already_done') return res.status(409).json({ ok: false, error: 'already_done', task: r.task });
  res.json({ ok: true, ...r.task });
});

// ---------- API quản trị ----------
function requireAdmin(req, res, next) {
  if (!authenticateAdmin(req, res)) return res.status(401).json({ ok: false, error: 'unauthorized' });
  next();
}

app.post('/api/admin/login', loginRateLimit, sameOrigin, (req, res) => {
  if (!ADMIN_PASSWORD) {
    return res.status(500).json({ ok: false, error: 'admin_password_not_configured' });
  }
  const pw = typeof req.body?.password === 'string' ? req.body.password : '';
  const a = Buffer.from(pw);
  const b = Buffer.from(ADMIN_PASSWORD);
  const match = a.length === b.length && crypto.timingSafeEqual(a, b);
  if (!match) return res.status(401).json({ ok: false, error: 'wrong_password' });
  issueAdminToken(req, res);
  res.json({ ok: true });
});

// Đăng xuất: hủy phiên Ở SERVER (xóa dòng trong DB) + xóa cookie với
// đúng thuộc tính đã set. Không bắt buộc phiên còn hạn — cookie hết hạn
// vẫn xóa được, gọi lặp lại vẫn 200.
app.post('/api/admin/logout', sameOrigin, (req, res) => {
  const token = req.cookies?.admin_token || req.headers['x-admin-token'];
  if (token && typeof token === 'string') db.deleteAdminSession(hashAdminToken(token));
  const clearOpts = adminCookieOptions(req);
  delete clearOpts.maxAge;
  res.clearCookie('admin_token', clearOpts);
  res.json({ ok: true });
});

app.get('/api/admin/stats', requireAdmin, (req, res) => {
  const product = typeof req.query.product === 'string' && req.query.product ? req.query.product : undefined;
  res.json({ ok: true, stats: db.stats(product) });
});

app.get('/api/admin/licenses', requireAdmin, (req, res) => {
  const product = typeof req.query.product === 'string' && req.query.product ? req.query.product : undefined;
  res.json({ ok: true, licenses: db.listLicenses(product) });
});

app.post('/api/admin/licenses', requireAdmin, sameOrigin, (req, res) => {
  const days = Number(req.body?.days);
  const maxDevices = Number(req.body?.maxDevices);
  const note = typeof req.body?.note === 'string' ? req.body.note.slice(0, 200) : '';
  const rawEmail = typeof req.body?.email === 'string' ? req.body.email : '';
  const zalo = sanitizeZalo(req.body?.zalo);
  if (zalo === null) {
    return res.status(400).json({ ok: false, error: 'bad_zalo' });
  }
  const opts = {
    days: Number.isFinite(days) && days >= 0 && days <= 3650 ? Math.floor(days) : 30,
    maxDevices: Number.isFinite(maxDevices) && maxDevices >= 0 && maxDevices <= 20 ? Math.floor(maxDevices) : 2,
    note
  };
  // days = 0 → không giới hạn thời gian; maxDevices = 0 → không giới hạn
  // thiết bị.
  // Tạo theo email: khách không nhận key — chỉ kích hoạt email đó.
  // Email đã có license thì báo 409 kèm bản hiện có (xóa bản cũ rồi tạo
  // lại, hoặc khóa/mở lại bản cũ).
  if (rawEmail) {
    if (!isValidEmail(rawEmail)) {
      return res.status(400).json({ ok: false, error: 'bad_email' });
    }
    const email = normalizeEmail(rawEmail);
    const existing = db.findLicenseByEmail(email);
    if (existing) {
      return res.status(409).json({ ok: false, error: 'email_exists', license: existing });
    }
    const lic = makeEmailLicense({ ...opts, email });
    const saved = db.createLicense({
      keyHash: lic.keyHash, prefix: lic.prefix, note: lic.note,
      expiresAt: lic.expiresAt, maxDevices: lic.maxDevices, email: lic.email, zalo
    });
    return res.json({ ok: true, email: lic.email, license: saved });
  }
  const lic = makeLicense(opts);
  const saved = db.createLicense({
    keyHash: lic.keyHash, prefix: lic.prefix, note: lic.note,
    expiresAt: lic.expiresAt, maxDevices: lic.maxDevices, zalo
  });
  // Key gốc chỉ trả về 1 lần duy nhất lúc tạo — lưu lại ngay, không xem lại được.
  res.json({ ok: true, key: lic.key, license: saved });
});

// Số Zalo: chỉ nhận chuỗi số (cho phép + ở đầu, 9–15 số), rỗng = không có.
// Trả số đã chuẩn hoá, hoặc null khi sai định dạng.
function sanitizeZalo(v) {
  if (v === undefined || v === null || v === '') return '';
  if (typeof v !== 'string') return null;
  const z = v.trim().replace(/[\s.]/g, '');
  if (!/^\+?\d{9,15}$/.test(z)) return null;
  return z;
}

// Sửa thông tin khách: PATCH /api/admin/licenses/:id
// Body (chỉ gửi trường muốn đổi): { zalo, note, maxDevices,
// expiresAtISO ('YYYY-MM-DD' — hết hạn cuối ngày đó, giờ VN),
// unlimitedTime (true → không giới hạn), days (số ngày kể từ hôm nay,
// 0 → không giới hạn) }.
app.patch('/api/admin/licenses/:id', requireAdmin, sameOrigin, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isFinite(id)) return res.status(400).json({ ok: false, error: 'bad_id' });
  const patch = {};
  if (req.body?.zalo !== undefined) {
    const z = sanitizeZalo(req.body.zalo);
    if (z === null) return res.status(400).json({ ok: false, error: 'bad_zalo' });
    patch.zalo = z;
  }
  if (typeof req.body?.note === 'string') patch.note = req.body.note.slice(0, 200);
  if (req.body?.maxDevices !== undefined) {
    const md = Number(req.body.maxDevices);
    if (!Number.isFinite(md) || md < 0 || md > 20) {
      return res.status(400).json({ ok: false, error: 'bad_max_devices' });
    }
    patch.maxDevices = Math.floor(md);
  }
  if (req.body?.unlimitedTime === true) {
    patch.expiresAt = UNLIMITED_EXPIRES_AT;
  } else if (typeof req.body?.expiresAtISO === 'string' && req.body.expiresAtISO) {
    const ms = Date.parse(req.body.expiresAtISO + 'T23:59:59.999+07:00');
    if (!Number.isFinite(ms)) return res.status(400).json({ ok: false, error: 'bad_expiry' });
    patch.expiresAt = ms;
  } else if (req.body?.days !== undefined) {
    const d = Number(req.body.days);
    if (!Number.isFinite(d) || d < 0 || d > 3650) {
      return res.status(400).json({ ok: false, error: 'bad_days' });
    }
    patch.expiresAt = d === 0 ? UNLIMITED_EXPIRES_AT : Date.now() + Math.floor(d) * 24 * 60 * 60 * 1000;
  }
  const updated = db.updateLicense(id, patch);
  if (!updated) return res.status(404).json({ ok: false, error: 'not_found' });
  res.json({ ok: true, license: updated });
});

app.post('/api/admin/licenses/:id/revoke', requireAdmin, sameOrigin, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isFinite(id)) return res.status(400).json({ ok: false, error: 'bad_id' });
  const ok = db.revokeLicense(id, true);
  res.json({ ok });
});

app.post('/api/admin/licenses/:id/restore', requireAdmin, sameOrigin, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isFinite(id)) return res.status(400).json({ ok: false, error: 'bad_id' });
  const ok = db.revokeLicense(id, false);
  res.json({ ok });
});

app.delete('/api/admin/licenses/:id', requireAdmin, sameOrigin, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isFinite(id)) return res.status(400).json({ ok: false, error: 'bad_id' });
  const ok = db.deleteLicense(id);
  res.json({ ok });
});

// ---------- API quản trị: Blueberry Flow (1.4.0) ----------
// Tất cả endpoint dưới đây CHỈ chạm product='blueberry-flow'.
// Tạo license Flow: body { email (bắt buộc), plan ('free'|'pro'|'vip',
// mặc định 'free'), days (mặc định 30, 0 = không hết hạn),
// monthlyQuota (ghi đè gói — vd Pro tặng 500), note, zalo }.
// Email đã có license Flow thì 409 (email_exists) — cùng email vẫn có thể
// có license Doc Helper riêng, không ảnh hưởng.
app.get('/api/flow/stats', requireAdmin, (req, res) => {
  res.json({ ok: true, stats: db.flowStats() });
});

app.get('/api/admin/flow/licenses', requireAdmin, (req, res) => {
  const plan = typeof req.query.plan === 'string' && req.query.plan ? req.query.plan : undefined;
  let list = db.listLicenses('blueberry-flow');
  if (plan) list = list.filter((l) => l.plan === plan);
  res.json({ ok: true, licenses: list });
});

app.post('/api/admin/flow/licenses', requireAdmin, sameOrigin, (req, res) => {
  const rawEmail = typeof req.body?.email === 'string' ? req.body.email : '';
  if (!isValidEmail(rawEmail)) return res.status(400).json({ ok: false, error: 'bad_email' });
  const email = normalizeEmail(rawEmail);
  const plan = typeof req.body?.plan === 'string' ? req.body.plan.toLowerCase() : 'free';
  if (!isValidFlowPlan(plan)) return res.status(400).json({ ok: false, error: 'bad_plan' });
  const days = Number(req.body?.days);
  const optsDays = Number.isFinite(days) && days >= 0 && days <= 3650 ? Math.floor(days) : 30;
  const zalo = sanitizeZalo(req.body?.zalo);
  if (zalo === null) return res.status(400).json({ ok: false, error: 'bad_zalo' });
  const note = typeof req.body?.note === 'string' ? req.body.note.slice(0, 200) : '';
  let quota = null;
  if (req.body?.monthlyQuota !== undefined && req.body?.monthlyQuota !== null && req.body?.monthlyQuota !== '') {
    const q = Number(req.body.monthlyQuota);
    if (!Number.isFinite(q) || q < 0 || q > 100000) return res.status(400).json({ ok: false, error: 'bad_quota' });
    quota = Math.floor(q);
  }
  const existing = db.findLicenseByEmail(email, 'blueberry-flow');
  if (existing) return res.status(409).json({ ok: false, error: 'email_exists', license: existing });
  const lic = makeFlowEmailLicense({ days: optsDays, note, maxDevices: 0, email, plan, monthlyQuota: quota });
  const saved = db.createLicense({
    keyHash: lic.keyHash, prefix: lic.prefix, note: lic.note,
    expiresAt: lic.expiresAt, maxDevices: lic.maxDevices, email: lic.email, zalo,
    product: 'blueberry-flow', plan: lic.plan, monthlyQuota: lic.monthlyQuota
  });
  res.json({ ok: true, email: saved.email, license: saved });
});

app.patch('/api/admin/flow/licenses/:id', requireAdmin, sameOrigin, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isFinite(id)) return res.status(400).json({ ok: false, error: 'bad_id' });
  const lic = db.findFlowLicenseById(id);
  if (!lic) return res.status(404).json({ ok: false, error: 'not_found' });
  const patch = {};
  if (req.body?.zalo !== undefined) {
    const z = sanitizeZalo(req.body.zalo);
    if (z === null) return res.status(400).json({ ok: false, error: 'bad_zalo' });
    patch.zalo = z;
  }
  if (typeof req.body?.note === 'string') patch.note = req.body.note.slice(0, 200);
  if (typeof req.body?.plan === 'string') {
    if (!isValidFlowPlan(req.body.plan.toLowerCase())) return res.status(400).json({ ok: false, error: 'bad_plan' });
    patch.plan = req.body.plan.toLowerCase();
  }
  if (req.body?.monthlyQuota !== undefined) {
    if (req.body.monthlyQuota === null || req.body.monthlyQuota === '') patch.monthlyQuota = null;
    else {
      const q = Number(req.body.monthlyQuota);
      if (!Number.isFinite(q) || q < 0 || q > 100000) return res.status(400).json({ ok: false, error: 'bad_quota' });
      patch.monthlyQuota = Math.floor(q);
    }
  }
  if (req.body?.usedThisMonth !== undefined) {
    const u = Number(req.body.usedThisMonth);
    if (!Number.isFinite(u) || u < 0 || u > 100000) return res.status(400).json({ ok: false, error: 'bad_used' });
    patch.usedThisMonth = Math.floor(u);
  }
  if (req.body?.unlimitedTime === true) {
    patch.expiresAt = UNLIMITED_EXPIRES_AT;
  } else if (typeof req.body?.expiresAtISO === 'string' && req.body.expiresAtISO) {
    const ms = Date.parse(req.body.expiresAtISO + 'T23:59:59.999+07:00');
    if (!Number.isFinite(ms)) return res.status(400).json({ ok: false, error: 'bad_expiry' });
    patch.expiresAt = ms;
  } else if (req.body?.days !== undefined) {
    const d = Number(req.body.days);
    if (!Number.isFinite(d) || d < 0 || d > 3650) return res.status(400).json({ ok: false, error: 'bad_days' });
    patch.expiresAt = d === 0 ? UNLIMITED_EXPIRES_AT : Date.now() + Math.floor(d) * 24 * 60 * 60 * 1000;
  }
  const updated = db.updateLicense(id, patch);
  res.json({ ok: true, license: updated });
});

app.post('/api/admin/flow/licenses/:id/revoke', requireAdmin, sameOrigin, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isFinite(id)) return res.status(400).json({ ok: false, error: 'bad_id' });
  if (!db.findFlowLicenseById(id)) return res.status(404).json({ ok: false, error: 'not_found' });
  res.json({ ok: db.revokeLicense(id, true) });
});

app.post('/api/admin/flow/licenses/:id/restore', requireAdmin, sameOrigin, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isFinite(id)) return res.status(400).json({ ok: false, error: 'bad_id' });
  if (!db.findFlowLicenseById(id)) return res.status(404).json({ ok: false, error: 'not_found' });
  res.json({ ok: db.revokeLicense(id, false) });
});

app.delete('/api/admin/flow/licenses/:id', requireAdmin, sameOrigin, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isFinite(id)) return res.status(400).json({ ok: false, error: 'bad_id' });
  if (!db.findFlowLicenseById(id)) return res.status(404).json({ ok: false, error: 'not_found' });
  res.json({ ok: db.deleteLicense(id) });
});

app.get('/api/admin/flow/usage', requireAdmin, (req, res) => {
  const licenseId = req.query.licenseId ? Number(req.query.licenseId) : null;
  const limit = req.query.limit ? Number(req.query.limit) : 100;
  res.json({ ok: true, usage: db.listFlowUsage(Number.isFinite(licenseId) ? licenseId : null, limit) });
});

// ---------- License Hub: admin entitlements + bulk (1.6.0) ----------
// Tất cả endpoint dưới đây yêu cầu admin auth + same-origin (như admin cũ).
// Không nhận/lưu/trả mật khẩu plaintext ở bất kỳ đâu.
function expiresAtFromDays(days) {
  const d = Number.isFinite(days) ? Math.floor(days) : 30;
  return d === 0 ? UNLIMITED_EXPIRES_AT : Date.now() + Math.max(1, d) * 24 * 60 * 60 * 1000;
}
function hubIp(req) { return req.ip || req.socket?.remoteAddress || ''; }

// GET /api/admin/entitlements?product=&email=&status=&limit=&offset=
// Mặc định chỉ product học tập (digimar/fbads/dmos/appos); truyền product
// cụ thể để lọc 1 product. status: active | expired | revoked.
app.get('/api/admin/entitlements', requireAdmin, (req, res) => {
  const product = typeof req.query.product === 'string' && req.query.product ? req.query.product.trim() : '';
  if (product && !isValidHubProduct(product)) return res.status(400).json({ ok: false, error: 'bad_product' });
  const emailQ = typeof req.query.email === 'string' ? req.query.email.trim().toLowerCase() : '';
  const status = typeof req.query.status === 'string' ? req.query.status.trim() : '';
  const limit = req.query.limit ? Number(req.query.limit) : 100;
  const offset = req.query.offset ? Number(req.query.offset) : 0;
  const products = product ? [product] : HUB_APP_PRODUCTS;
  let list = [];
  for (const p of products) list = list.concat(db.listLicenses(p));
  list.sort((a, b) => b.id - a.id);
  if (emailQ) list = list.filter((l) => (l.email || '').toLowerCase().includes(emailQ));
  if (status === 'active') list = list.filter((l) => !l.revoked && l.expiresAt > Date.now());
  else if (status === 'expired') list = list.filter((l) => !l.revoked && l.expiresAt <= Date.now());
  else if (status === 'revoked') list = list.filter((l) => l.revoked);
  const total = list.length;
  const n = Number.isFinite(limit) && limit > 0 && limit <= 500 ? Math.floor(limit) : 100;
  const off = Number.isFinite(offset) && offset >= 0 ? Math.floor(offset) : 0;
  res.json({ ok: true, total, entitlements: list.slice(off, off + n) });
});

// POST /api/admin/entitlements — tạo 1 entitlement.
// Body: {email*, name, product*, role?, cohortId?, cohortName?, days?,
// maxDevices?, note?, zalo?, fbadsUsername?, bundleId?}
app.post('/api/admin/entitlements', requireAdmin, sameOrigin, (req, res) => {
  const rawEmail = typeof req.body?.email === 'string' ? req.body.email : '';
  if (!isValidEmail(rawEmail)) return res.status(400).json({ ok: false, error: 'bad_email' });
  const email = normalizeEmail(rawEmail);
  const product = typeof req.body?.product === 'string' ? req.body.product.trim() : '';
  if (!isValidHubAppProduct(product)) return res.status(400).json({ ok: false, error: 'bad_product' });
  const role = typeof req.body?.role === 'string' && req.body.role ? req.body.role.toLowerCase() : 'student';
  if (!isValidRoleForProduct(role, product)) {
    return res.status(400).json({ ok: false, error: 'bad_role', detail: product === 'fbads' ? 'FBADS chỉ có teacher là cao nhất.' : 'Role phải là student | teacher | admin.' });
  }
  const days = req.body?.days === undefined ? 30 : Number(req.body.days);
  if (!Number.isFinite(days) || days < 0 || days > 3650) return res.status(400).json({ ok: false, error: 'bad_days' });
  const maxDevices = req.body?.maxDevices === undefined ? 2 : Number(req.body.maxDevices);
  if (!Number.isFinite(maxDevices) || maxDevices < 0 || maxDevices > 20) return res.status(400).json({ ok: false, error: 'bad_max_devices' });
  const zalo = sanitizeZalo(req.body?.zalo);
  if (zalo === null) return res.status(400).json({ ok: false, error: 'bad_zalo' });
  const fbadsUsername = typeof req.body?.fbadsUsername === 'string' ? req.body.fbadsUsername.trim() : '';
  if (product === 'fbads' && fbadsUsername) {
    if (!isValidFbadsUsername(fbadsUsername)) return res.status(400).json({ ok: false, error: 'bad_fbads_username' });
    const taken = db.findLicenseByFbadsUsername(fbadsUsername);
    if (taken && !taken.revoked) return res.status(409).json({ ok: false, error: 'fbads_username_taken', license: taken });
  }
  if (product !== 'fbads' && fbadsUsername) return res.status(400).json({ ok: false, error: 'bad_fbads_username', detail: 'fbadsUsername chỉ dùng cho product fbads.' });
  const existing = db.findActiveLicenseByEmail(email, product);
  if (existing) return res.status(409).json({ ok: false, error: 'entitlement_exists', license: existing });
  const name = typeof req.body?.name === 'string' ? req.body.name.trim().slice(0, 200) : '';
  const note = typeof req.body?.note === 'string' ? req.body.note.slice(0, 200) : '';
  const cohortId = typeof req.body?.cohortId === 'string' ? req.body.cohortId.trim().slice(0, 120) : '';
  const cohortName = typeof req.body?.cohortName === 'string' ? req.body.cohortName.trim().slice(0, 120) : (typeof req.body?.cohort === 'string' ? req.body.cohort.trim().slice(0, 120) : '');
  const bundleId = typeof req.body?.bundleId === 'string' ? req.body.bundleId.trim().slice(0, 120) : '';
  const lic = makeEmailLicense({ days: Math.floor(days), note, maxDevices: Math.floor(maxDevices), email });
  let saved;
  try {
    saved = db.createLicense({
      keyHash: lic.keyHash, prefix: lic.prefix, note: lic.note,
      expiresAt: lic.expiresAt, maxDevices: lic.maxDevices, email: lic.email, zalo,
      product, role, cohortId, cohortName: cohortName || cohortId, fbadsUsername, source: 'manual', bundleId
    });
  } catch (e) {
    if (String(e.message || '').includes('UNIQUE constraint')) {
      return res.status(409).json({ ok: false, error: 'entitlement_exists' });
    }
    throw e;
  }
  db.upsertHubAccount(email, { name, zalo, note });
  db.audit({ actor: 'admin', action: 'entitlement.create', email, product, licenseId: saved.id, detail: { role, cohortId }, ip: hubIp(req) });
  res.json({ ok: true, license: saved });
});

function loadHubEntitlement(req, res) {
  const id = Number(req.params.id);
  if (!Number.isFinite(id)) { res.status(400).json({ ok: false, error: 'bad_id' }); return null; }
  const lic = db.findLicenseById(id);
  if (!lic || !isValidHubAppProduct(lic.product)) { res.status(404).json({ ok: false, error: 'not_found' }); return null; }
  return lic;
}

// PATCH /api/admin/entitlements/:id — sửa role/cohort/hạn/thiết bị/ghi chú/
// Zalo/username FBADS. {revoked:true|false} để khóa/mở.
app.patch('/api/admin/entitlements/:id', requireAdmin, sameOrigin, (req, res) => {
  const lic = loadHubEntitlement(req, res);
  if (!lic) return;
  const patch = {};
  if (typeof req.body?.role === 'string' && req.body.role) {
    const role = req.body.role.toLowerCase();
    if (!isValidRoleForProduct(role, lic.product)) return res.status(400).json({ ok: false, error: 'bad_role' });
    patch.role = role;
  }
  if (typeof req.body?.cohortId === 'string') patch.cohortId = req.body.cohortId.trim().slice(0, 120);
  if (typeof req.body?.cohortName === 'string') patch.cohortName = req.body.cohortName.trim().slice(0, 120);
  else if (typeof req.body?.cohort === 'string') patch.cohortName = req.body.cohort.trim().slice(0, 120);
  if (req.body?.fbadsUsername !== undefined) {
    const u = typeof req.body.fbadsUsername === 'string' ? req.body.fbadsUsername.trim() : '';
    if (lic.product !== 'fbads' && u) return res.status(400).json({ ok: false, error: 'bad_fbads_username' });
    if (u && !isValidFbadsUsername(u)) return res.status(400).json({ ok: false, error: 'bad_fbads_username' });
    if (u) {
      const taken = db.findLicenseByFbadsUsername(u);
      if (taken && taken.id !== lic.id && !taken.revoked) return res.status(409).json({ ok: false, error: 'fbads_username_taken' });
    }
    patch.fbadsUsername = u;
  }
  if (req.body?.zalo !== undefined) {
    const z = sanitizeZalo(req.body.zalo);
    if (z === null) return res.status(400).json({ ok: false, error: 'bad_zalo' });
    patch.zalo = z;
  }
  if (typeof req.body?.note === 'string') patch.note = req.body.note.slice(0, 200);
  if (req.body?.maxDevices !== undefined) {
    const md = Number(req.body.maxDevices);
    if (!Number.isFinite(md) || md < 0 || md > 20) return res.status(400).json({ ok: false, error: 'bad_max_devices' });
    patch.maxDevices = Math.floor(md);
  }
  if (req.body?.unlimitedTime === true) patch.expiresAt = UNLIMITED_EXPIRES_AT;
  else if (typeof req.body?.expiresAtISO === 'string' && req.body.expiresAtISO) {
    const ms = Date.parse(req.body.expiresAtISO + 'T23:59:59.999+07:00');
    if (!Number.isFinite(ms)) return res.status(400).json({ ok: false, error: 'bad_expiry' });
    patch.expiresAt = ms;
  } else if (req.body?.days !== undefined) {
    const d = Number(req.body.days);
    if (!Number.isFinite(d) || d < 0 || d > 3650) return res.status(400).json({ ok: false, error: 'bad_days' });
    patch.expiresAt = expiresAtFromDays(d);
  }
  const updated = db.updateLicense(lic.id, patch);
  if (req.body?.revoked === true || req.body?.revoked === false) {
    db.revokeLicense(lic.id, req.body.revoked);
  }
  const finalLic = db.findLicenseById(lic.id);
  db.audit({ actor: 'admin', action: 'entitlement.update', email: lic.email, product: lic.product, licenseId: lic.id, detail: { patch: Object.keys(patch), revoked: req.body?.revoked }, ip: hubIp(req) });
  res.json({ ok: true, license: finalLic || updated });
});

app.post('/api/admin/entitlements/:id/revoke', requireAdmin, sameOrigin, (req, res) => {
  const lic = loadHubEntitlement(req, res);
  if (!lic) return;
  db.revokeLicense(lic.id, true);
  db.audit({ actor: 'admin', action: 'entitlement.revoke', email: lic.email, product: lic.product, licenseId: lic.id, ip: hubIp(req) });
  res.json({ ok: true });
});

app.post('/api/admin/entitlements/:id/restore', requireAdmin, sameOrigin, (req, res) => {
  const lic = loadHubEntitlement(req, res);
  if (!lic) return;
  db.revokeLicense(lic.id, false);
  db.audit({ actor: 'admin', action: 'entitlement.restore', email: lic.email, product: lic.product, licenseId: lic.id, ip: hubIp(req) });
  res.json({ ok: true });
});

app.delete('/api/admin/entitlements/:id', requireAdmin, sameOrigin, (req, res) => {
  const lic = loadHubEntitlement(req, res);
  if (!lic) return;
  db.deleteLicense(lic.id);
  db.audit({ actor: 'admin', action: 'entitlement.delete', email: lic.email, product: lic.product, licenseId: lic.id, ip: hubIp(req) });
  res.json({ ok: true });
});

app.get('/api/admin/entitlements/:id/audit', requireAdmin, (req, res) => {
  const lic = loadHubEntitlement(req, res);
  if (!lic) return;
  res.json({ ok: true, audit: db.listAudit({ licenseId: lic.id, limit: 100 }) });
});

// ---------- Bulk: dry-run / commit / jobs (1.6.0) ----------
// Nhận rows JSON hoặc CSV text. Tối đa 500 rows/job. Không ghi DB ở
// dry-run ngoài việc lưu job + rows preview để commit tham chiếu jobId.
// Cột password trong file DMOS cũ (nếu có) bị bỏ qua, không lưu/log.
function bulkRowsFromBody(req) {
  if (typeof req.body?.csv === 'string' && req.body.csv.trim()) {
    const parsed = parseBulkCsv(req.body.csv);
    return { rows: parsed.rows, passwordIgnored: parsed.passwordIgnored, parseErrors: parsed.errors };
  }
  if (Array.isArray(req.body?.rows)) {
    const rows = req.body.rows.map((r, i) => {
      const apps = Array.isArray(r.apps)
        ? r.apps
        : String(r.apps || '').split(/[;,]/).map((a) => a.trim()).filter(Boolean);
      const roles = {};
      if (r.roles && typeof r.roles === 'object') Object.assign(roles, r.roles);
      for (const p of ['digimar', 'fbads', 'dmos', 'appos']) {
        if (typeof r[p + '_role'] === 'string' && r[p + '_role']) roles[p] = r[p + '_role'];
      }
      if (typeof r.role === 'string' && r.role) {
        for (const p of apps) if (!roles[p]) roles[p] = r.role;
      }
      return {
        rowNo: i + 2,
        name: typeof r.name === 'string' ? r.name : '',
        email: typeof r.email === 'string' ? r.email : '',
        apps, roles,
        fbadsUsername: typeof r.fbadsUsername === 'string' ? r.fbadsUsername : (typeof r.fbads_username === 'string' ? r.fbads_username : ''),
        cohort: typeof r.cohort === 'string' ? r.cohort : '',
        cohortId: typeof r.cohortId === 'string' ? r.cohortId : (typeof r.cohort_id === 'string' ? r.cohort_id : ''),
        expiresDays: r.expiresDays !== undefined ? Number(r.expiresDays) : (r.expires_days !== undefined ? Number(r.expires_days) : undefined),
        maxDevices: r.maxDevices !== undefined ? Number(r.maxDevices) : (r.max_devices !== undefined ? Number(r.max_devices) : undefined),
        note: typeof r.note === 'string' ? r.note : '',
        zalo: typeof r.zalo === 'string' ? r.zalo : '',
      };
    });
    return { rows, passwordIgnored: req.body.rows.some((r) => r && r.password !== undefined), parseErrors: [] };
  }
  return { rows: null, passwordIgnored: false, parseErrors: [{ code: 'bad_input', message: 'Gửi {rows:[...]} hoặc {csv:"..."}' }] };
}

function bulkOptionsFromBody(req) {
  const o = (req.body && typeof req.body.options === 'object' && req.body.options) || {};
  return {
    days: o.days === undefined ? 30 : Number(o.days),
    maxDevices: o.maxDevices === undefined ? 2 : Number(o.maxDevices),
    cohort: typeof o.cohort === 'string' ? o.cohort.trim().slice(0, 120) : '',
    updateExisting: o.updateExisting === true,
    bundleId: typeof o.bundleId === 'string' ? o.bundleId.trim().slice(0, 120) : '',
  };
}

function runBulkValidation(rawRows, options) {
  const ctx = {
    existingActive: db.listActiveEntitlementKeys(),
    existingUsernames: db.listFbadsUsernames(),
    fileSeen: new Set(),
    takenUsernames: new Set(),
  };
  const validated = [];
  let okRows = 0, errorRows = 0, skippedRows = 0;
  for (const raw of rawRows) {
    const input = { ...raw };
    if (input.expiresDays === undefined && Number.isFinite(options.days)) input.expiresDays = options.days;
    if (input.maxDevices === undefined && Number.isFinite(options.maxDevices)) input.maxDevices = options.maxDevices;
    if (!input.cohort && options.cohort) { input.cohort = options.cohort; input.cohortId = options.cohort; }
    const v = validateBulkRow(input, ctx);
    if (v.status === 'ok') okRows++;
    else if (v.status === 'skipped') skippedRows++;
    else errorRows++;
    validated.push({ ...v, rowNo: raw.rowNo });
  }
  return { validated, okRows, errorRows, skippedRows };
}

function bulkJobRowForDb(v, rowNo) {
  const r = v.row || {};
  return {
    rowNo,
    email: r.email || '',
    name: r.name || '',
    products: Array.isArray(r.apps) ? r.apps : [],
    roles: r.roles || {},
    status: v.status === 'ok' ? 'pending' : v.status,
    errorCode: v.errorCode || '',
    errorMessage: v.errorMessage || '',
    createdLicenseIds: [],
    // Row đã chuẩn hoá đầy đủ — commit từ jobId dùng lại đúng dữ liệu
    // đã preview (cohort, note, zalo, username FBADS đã gợi ý).
    rowJson: {
      name: r.name || '', email: r.email || '', apps: Array.isArray(r.apps) ? r.apps : [],
      roles: r.roles || {}, fbadsUsername: r.fbadsUsername || '',
      cohort: r.cohort || '', cohortId: r.cohortId || '',
      expiresDays: r.expiresDays, maxDevices: r.maxDevices,
      note: r.note || '', zalo: r.zalo || '',
    },
  };
}

app.post('/api/admin/bulk-licenses/dry-run', requireAdmin, sameOrigin, bulkDryRunRateLimit, (req, res) => {
  const { rows, passwordIgnored, parseErrors } = bulkRowsFromBody(req);
  if (!rows) return res.status(400).json({ ok: false, error: 'bad_input', detail: parseErrors[0]?.message });
  if (!rows.length) return res.status(400).json({ ok: false, error: 'empty_rows' });
  if (rows.length > BULK_MAX_ROWS) {
    return res.status(400).json({ ok: false, error: 'too_many_rows', detail: `Tối đa ${BULK_MAX_ROWS} dòng/job — tách file thành nhiều job.` });
  }
  const options = bulkOptionsFromBody(req);
  if (!Number.isFinite(options.days) || options.days < 0 || options.days > 3650) return res.status(400).json({ ok: false, error: 'bad_days' });
  if (!Number.isFinite(options.maxDevices) || options.maxDevices < 0 || options.maxDevices > 20) return res.status(400).json({ ok: false, error: 'bad_max_devices' });
  const { validated, okRows, errorRows, skippedRows } = runBulkValidation(rows, options);
  const inputHash = hashInput(JSON.stringify({ rows, options }));
  const job = db.createBulkJob({
    createdBy: 'admin', totalRows: rows.length, okRows, errorRows, skippedRows,
    inputHash, options, rows: validated.map((v, i) => bulkJobRowForDb(v, rows[i].rowNo || i + 2)),
  });
  res.json({
    ok: true, jobId: job.id, status: 'dry_run',
    totalRows: rows.length, okRows, errorRows, skippedRows,
    passwordIgnored,
    rows: validated.map((v, i) => ({
      rowNo: rows[i].rowNo || i + 2,
      name: (v.row || {}).name || rows[i].name || '',
      email: (v.row || {}).email || '',
      products: (v.row || {}).apps || [],
      roles: (v.row || {}).roles || {},
      fbadsUsername: (v.row || {}).fbadsUsername || '',
      fbadsUsernameSuggested: !!(v.row || {}).fbadsUsernameSuggested,
      status: v.status, errorCode: v.errorCode || '', errorMessage: v.errorMessage || '',
    })),
  });
});

// Commit 1 job đã dry-run (jobId) hoặc commit trực tiếp từ rows/CSV.
// Idempotency: commit lại cùng jobId đã committed -> trả summary cũ,
// không tạo trùng. Row lỗi không chặn row khác.
app.post('/api/admin/bulk-licenses/commit', requireAdmin, sameOrigin, bulkCommitRateLimit, (req, res) => {
  const idempotencyKey = typeof req.headers['idempotency-key'] === 'string' ? req.headers['idempotency-key'].slice(0, 200) : '';
  let job = null;
  let options;
  let validatedRows; // [{rowNo, name, email, products, roles, fbadsUsername, cohort, expiresDays, maxDevices, note, zalo, status, errorCode, errorMessage}]
  if (req.body?.jobId !== undefined && req.body?.jobId !== null && req.body?.jobId !== '') {
    const jobId = Number(req.body.jobId);
    if (!Number.isFinite(jobId)) return res.status(400).json({ ok: false, error: 'bad_job_id' });
    job = db.getBulkJob(jobId);
    if (!job) return res.status(404).json({ ok: false, error: 'job_not_found' });
    if (job.status === 'committed') {
      return res.json({ ok: true, jobId: job.id, status: 'committed', deduped: true, ...job.resultSummary });
    }
    if (job.status !== 'dry_run') return res.status(409).json({ ok: false, error: 'job_not_committable', status: job.status });
    options = job.options;
    // Validate lại với DB hiện tại (kể từ dry-run có thể đã có license
    // mới) — dùng đúng row đã chuẩn hoá + preview ở dry-run. Chỉ validate
    // lại row đã ok ở dry-run; row lỗi/bỏ qua ở dry-run giữ nguyên verdict
    // (dữ liệu lỗi như role sai không được "chữa lành" thành ok khi commit).
    const { validated } = runBulkValidation(
      job.rows.filter((r) => r.status === 'pending').map((r) => ({
        rowNo: r.rowNo,
        name: (r.rowJson || {}).name || r.name,
        email: (r.rowJson || {}).email || r.email,
        apps: r.products,
        roles: r.roles,
        fbadsUsername: (r.rowJson || {}).fbadsUsername || '',
        cohort: (r.rowJson || {}).cohort || '',
        cohortId: (r.rowJson || {}).cohortId || '',
        expiresDays: (r.rowJson || {}).expiresDays,
        maxDevices: (r.rowJson || {}).maxDevices,
        note: (r.rowJson || {}).note || '',
        zalo: (r.rowJson || {}).zalo || '',
      })),
      options
    );
    const revalidated = new Map(validated.map((v) => [v.rowNo, v]));
    validatedRows = job.rows.map((r) => {
      if (r.status === 'error') {
        return { status: 'error', errorCode: r.errorCode, errorMessage: r.errorMessage, row: r.rowJson || {}, dbRowId: r.id, rowNo: r.rowNo };
      }
      if (r.status === 'skipped') {
        return { status: 'skipped', errorCode: 'already_exists', errorMessage: r.errorMessage || '', row: r.rowJson || {}, dbRowId: r.id, rowNo: r.rowNo };
      }
      const v = revalidated.get(r.rowNo) || { status: 'error', errorCode: 'revalidate_failed', errorMessage: 'Không validate lại được row.', row: r.rowJson || {} };
      return { ...v, dbRowId: r.id, rowNo: r.rowNo };
    });
  } else {
    const { rows, passwordIgnored, parseErrors } = bulkRowsFromBody(req);
    if (!rows) return res.status(400).json({ ok: false, error: 'bad_input', detail: parseErrors[0]?.message });
    if (!rows.length) return res.status(400).json({ ok: false, error: 'empty_rows' });
    if (rows.length > BULK_MAX_ROWS) return res.status(400).json({ ok: false, error: 'too_many_rows' });
    options = bulkOptionsFromBody(req);
    if (!Number.isFinite(options.days) || options.days < 0 || options.days > 3650) return res.status(400).json({ ok: false, error: 'bad_days' });
    if (!Number.isFinite(options.maxDevices) || options.maxDevices < 0 || options.maxDevices > 20) return res.status(400).json({ ok: false, error: 'bad_max_devices' });
    const inputHash = hashInput(JSON.stringify({ rows, options, idempotencyKey }));
    const prior = db.listBulkJobs(200).find((j) => j.inputHash === inputHash && j.status === 'committed');
    if (prior) {
      return res.json({ ok: true, jobId: prior.id, status: 'committed', deduped: true, ...prior.resultSummary });
    }
    const { validated, okRows, errorRows, skippedRows } = runBulkValidation(rows, options);
    job = db.createBulkJob({
      createdBy: 'admin', totalRows: rows.length, okRows, errorRows, skippedRows,
      inputHash, options, rows: validated.map((v, i) => bulkJobRowForDb(v, rows[i].rowNo || i + 2)),
    });
    job = db.getBulkJob(job.id);
    validatedRows = validated.map((v, i) => ({ ...v, dbRowId: job.rows[i].id, rowNo: job.rows[i].rowNo }));
    void passwordIgnored;
  }

  let created = 0, updated = 0, skipped = 0, failed = 0;
  const errors = [];
  for (const v of validatedRows) {
    const r = v.row || {};
    if (v.status === 'error') {
      failed++;
      errors.push({ rowNo: v.rowNo, email: r.email || '', errorCode: v.errorCode, errorMessage: v.errorMessage });
      db.updateBulkJobRow(v.dbRowId, { status: 'error', errorCode: v.errorCode, errorMessage: v.errorMessage });
      continue;
    }
    if (v.status === 'skipped') {
      skipped++;
      db.updateBulkJobRow(v.dbRowId, { status: 'skipped', errorCode: 'already_exists', errorMessage: v.errorMessage || '' });
      continue;
    }
    // status ok: tạo từng product; product nào đã có thì skip riêng.
    const createdIds = [];
    let rowFailed = false;
    let rowSkipped = false;
    for (const product of r.apps || []) {
      const existing = db.findActiveLicenseByEmail(r.email, product);
      if (existing) {
        if (options.updateExisting) {
          const patch = { role: (r.roles || {})[product] || 'student' };
          if (r.cohortId) { patch.cohortId = r.cohortId; patch.cohortName = r.cohort || r.cohortId; }
          if (Number.isFinite(r.expiresDays)) patch.expiresAt = expiresAtFromDays(r.expiresDays);
          if (Number.isFinite(r.maxDevices)) patch.maxDevices = r.maxDevices;
          if (product === 'fbads' && r.fbadsUsername) patch.fbadsUsername = r.fbadsUsername;
          db.updateLicense(existing.id, patch);
          updated++;
          createdIds.push(existing.id);
          db.audit({ actor: 'admin', action: 'entitlement.update', email: r.email, product, licenseId: existing.id, jobId: job.id, detail: { bulk: true }, ip: hubIp(req) });
        } else {
          rowSkipped = true;
          skipped++;
        }
        continue;
      }
      try {
        const lic = makeEmailLicense({
          days: Number.isFinite(r.expiresDays) ? Math.floor(r.expiresDays) : 30,
          note: r.note || '', maxDevices: Number.isFinite(r.maxDevices) ? Math.floor(r.maxDevices) : 2, email: r.email,
        });
        const saved = db.createLicense({
          keyHash: lic.keyHash, prefix: lic.prefix, note: lic.note,
          expiresAt: lic.expiresAt, maxDevices: lic.maxDevices, email: lic.email, zalo: r.zalo || '',
          product, role: (r.roles || {})[product] || 'student',
          cohortId: r.cohortId || '', cohortName: r.cohort || r.cohortId || '',
          fbadsUsername: product === 'fbads' ? (r.fbadsUsername || '') : '',
          source: 'bulk', jobId: job.id, bundleId: options.bundleId || '',
        });
        created++;
        createdIds.push(saved.id);
        db.audit({ actor: 'admin', action: 'entitlement.create', email: r.email, product, licenseId: saved.id, jobId: job.id, detail: { bulk: true, role: (r.roles || {})[product] || 'student' }, ip: hubIp(req) });
      } catch (e) {
        rowFailed = true;
        failed++;
        errors.push({ rowNo: v.rowNo, email: r.email || '', errorCode: 'create_failed', errorMessage: String(e.message || e).slice(0, 200) });
      }
    }
    db.upsertHubAccount(r.email, { name: r.name || '', zalo: r.zalo || '', note: r.note || '' });
    const rowStatus = rowFailed && !createdIds.length ? 'error' : (createdIds.length && rowSkipped ? 'partial' : (createdIds.length ? 'created' : 'skipped'));
    db.updateBulkJobRow(v.dbRowId, { status: rowStatus, createdLicenseIds: createdIds });
  }
  const summary = { created, updated, skipped, failed, errors, totalRows: job.totalRows };
  db.updateBulkJob(job.id, { status: 'committed', okRows: created + updated, errorRows: failed, skippedRows: skipped, resultSummary: summary });
  db.audit({ actor: 'admin', action: 'bulk.commit', email: '', product: '', jobId: job.id, detail: { created, updated, skipped, failed }, ip: hubIp(req) });
  res.json({ ok: true, jobId: job.id, status: 'committed', ...summary });
});

app.get('/api/admin/bulk-jobs', requireAdmin, (req, res) => {
  const limit = req.query.limit ? Number(req.query.limit) : 50;
  res.json({ ok: true, jobs: db.listBulkJobs(limit) });
});

app.get('/api/admin/bulk-jobs/:id', requireAdmin, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isFinite(id)) return res.status(400).json({ ok: false, error: 'bad_id' });
  const job = db.getBulkJob(id);
  if (!job) return res.status(404).json({ ok: false, error: 'not_found' });
  res.json({ ok: true, job });
});

// CSV tương thích DMOS (GĐ1): name,email,role — không chứa password.
// Chỉ gồm row đã commit có product dmos.
app.get('/api/admin/bulk-jobs/:id/dmos-csv', requireAdmin, (req, res) => {
  const id = Number(req.params.id);
  if (!Number.isFinite(id)) return res.status(400).json({ ok: false, error: 'bad_id' });
  const job = db.getBulkJob(id);
  if (!job) return res.status(404).json({ ok: false, error: 'not_found' });
  const rows = job.rows
    .filter((r) => (r.products || []).includes('dmos') && ['created', 'partial', 'skipped'].includes(r.status))
    .map((r) => ({ name: r.name, email: r.email, role: (r.roles || {}).dmos || 'student' }));
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', `attachment; filename="dmos-import-job-${id}.csv"`);
  res.send(dmosCsv(rows));
});

app.get('/api/admin/bulk-licenses/sample-csv', requireAdmin, (req, res) => {
  res.setHeader('Content-Type', 'text/csv; charset=utf-8');
  res.setHeader('Content-Disposition', 'attachment; filename="bulk-sample.csv"');
  res.send(sampleBulkCsv());
});

// Chỉ lắng nghe khi chạy trực tiếp (node server.js). Khi được require
// (test HTTP) thì chỉ export app, không tự mở cổng.
if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`[license-server] listening on :${PORT} (db: ${db.DB_PATH})`);
    if (!ADMIN_PASSWORD) {
      console.log('[license-server] WARNING: ADMIN_PASSWORD chưa đặt — /admin chưa đăng nhập được. Đặt biến môi trường ADMIN_PASSWORD.');
    }
  });
}

module.exports = app;
