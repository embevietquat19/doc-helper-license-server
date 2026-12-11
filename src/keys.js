// Doc Helper License Server 1.2.0 — src/keys.js
// Định dạng key: TLV-XXXX-XXXX-XXXX-XXXX (16 ký tự, Crockford base32,
// bỏ 0/O/1/I/L để tránh nhầm khi gõ tay). 16 ký tự = 80 bit — không đoán
// nổi, kể cả khi kẻ xấu thử hàng triệu lần (có rate-limit ở /verify).
// Từ 1.1.0: license có thể gắn với EMAIL khách thay vì key rời — khách
// thanh toán rồi gửi email, shop kích hoạt email đó; extension nhập email
// là tải được, không cần cấp key.
// Từ 1.2.0: license KHÔNG GIỚI HẠN — days = 0 → hết hạn 31/12/9999
// (UNLIMITED_EXPIRES_AT), maxDevices = 0 → không giới hạn thiết bị.
// Dùng mốc 9999 thay vì NULL để không phải migrate DB đang chạy.
'use strict';
const crypto = require('node:crypto');

const ALPHABET = 'ABCDEFGHJKMNPQRSTVWXYZ0123456789'; // Crockford base32, không 0/O/1/I/L
const KEY_RE = /^TLV-([A-Z0-9]{4})-([A-Z0-9]{4})-([A-Z0-9]{4})-([A-Z0-9]{4})$/;

function generateKey() {
  const bytes = crypto.randomBytes(10); // 80 bit
  let bits = 0;
  let value = 0;
  let out = '';
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += ALPHABET[(value >> bits) & 31];
    }
  }
  if (bits > 0) out += ALPHABET[(value << (5 - bits)) & 31];
  return `TLV-${out.slice(0, 4)}-${out.slice(4, 8)}-${out.slice(8, 12)}-${out.slice(12, 16)}`;
}

// Chuẩn hoá key người dùng nhập: bỏ khoảng trắng/gạch, viết hoa, thêm dấu -.
// Lưu ý: chỉ sửa O/I/L trong PHẦN THÂN key (TLV là tiền tố cố định, chữ L
// trong đó không được đổi thành 1).
function normalizeKey(raw) {
  if (typeof raw !== 'string') return '';
  let clean = raw.toUpperCase().replace(/[^A-Z0-9]/g, '');
  if (clean.startsWith('TLV')) clean = clean.slice(3);
  const body = clean.replace(/O/g, '0').replace(/I/g, '1').replace(/L/g, '1');
  if (body.length !== 16) return '';
  return `TLV-${body.slice(0, 4)}-${body.slice(4, 8)}-${body.slice(8, 12)}-${body.slice(12, 16)}`;
}

function isValidKeyFormat(raw) {
  return KEY_RE.test(normalizeKey(raw));
}

function hashKey(normalizedKey) {
  return crypto.createHash('sha256').update(normalizedKey, 'utf8').digest('hex');
}

// Mốc "không giới hạn thời gian": 31/12/9999 23:59:59.999 UTC.
// DB hiện tại để expires_at NOT NULL nên dùng mốc này thay vì NULL —
// mọi phép so sánh hết hạn vẫn đúng, không cần migrate DB đang chạy.
const UNLIMITED_EXPIRES_AT = 253402300799999;

function isUnlimitedExpiry(expiresAt) {
  return typeof expiresAt === 'number' && expiresAt >= UNLIMITED_EXPIRES_AT;
}

// Số ngày còn lại (làm tròn lên); null khi không giới hạn thời gian.
function daysRemaining(expiresAt, nowMs) {
  if (isUnlimitedExpiry(expiresAt)) return null;
  const now = typeof nowMs === 'number' ? nowMs : Date.now();
  return Math.max(0, Math.ceil((expiresAt - now) / (24 * 60 * 60 * 1000)));
}

function isUnlimitedDevices(maxDevices) {
  return maxDevices === 0;
}

// Tạo key mới: { key (hiển thị 1 lần duy nhất), prefix, expiresAt }.
// days: số ngày dùng được (mặc định 30); days = 0 → không giới hạn thời
// gian. maxDevices = 0 → không giới hạn thiết bị.
function makeLicense({ days = 30, note = '', maxDevices = 2 } = {}) {
  const key = generateKey();
  const expiresAt = days === 0 ? UNLIMITED_EXPIRES_AT : Date.now() + Math.max(1, days) * 24 * 60 * 60 * 1000;
  return {
    key,
    keyHash: hashKey(key),
    prefix: key.slice(0, 8), // "TLV-XXXX" — để nhận diện key trong danh sách
    note,
    expiresAt,
    maxDevices
  };
}

// --- License theo email ---
// Chuẩn hoá email: cắt khoảng trắng, viết thường (so sánh không phân biệt
// hoa/thường).
function normalizeEmail(raw) {
  if (typeof raw !== 'string') return '';
  return raw.trim().toLowerCase();
}

function isValidEmail(raw) {
  const e = normalizeEmail(raw);
  return e.length > 0 && e.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(e);
}

// Tạo license theo email: khách không nhận key — key_hash lưu 1 key ngẫu
// nhiên rồi bỏ đi (không trả về, không ai biết), chỉ để đủ cột NOT NULL /
// UNIQUE của bảng. prefix 'EMAIL' để nhận diện trong danh sách.
function makeEmailLicense({ days = 30, note = '', maxDevices = 2, email = '' } = {}) {
  const key = generateKey(); // sinh rồi bỏ — không trả về cho ai
  const expiresAt = days === 0 ? UNLIMITED_EXPIRES_AT : Date.now() + Math.max(1, days) * 24 * 60 * 60 * 1000;
  return {
    email: normalizeEmail(email),
    keyHash: hashKey(key),
    prefix: 'EMAIL',
    note,
    expiresAt,
    maxDevices
  };
}


// --- Blueberry Flow (server 1.4.0) ---
// Gói đã chốt: Free 30 lượt/tháng, Pro 300 lượt/tháng, VIP không giới hạn.
// monthlyQuota null = không giới hạn (VIP). 1 lượt = 1 đơn vị quota;
// video tính 5 đơn vị (phía extension gửi units=5 khi consume).
const FLOW_PLANS = { free: 30, pro: 300, vip: null };
function isValidFlowPlan(plan) {
  return plan === 'free' || plan === 'pro' || plan === 'vip';
}
// License Flow theo email (giống makeEmailLicense của Doc Helper, thêm
// product='blueberry-flow' + plan + monthlyQuota). days=0 → không hết hạn.
function makeFlowEmailLicense({ days = 30, note = '', maxDevices = 0, email = '', plan = 'free', monthlyQuota } = {}) {
  const base = makeEmailLicense({ days, note, maxDevices, email });
  const quota = monthlyQuota !== undefined && monthlyQuota !== null
    ? monthlyQuota
    : FLOW_PLANS[plan];
  return { ...base, product: 'blueberry-flow', plan, monthlyQuota: quota };
}

// --- License Hub (server 1.6.0) ---
// Product dùng chung cho hub: Doc Helper / Blueberry / Flow giữ nguyên,
// thêm digimar / fbads / dmos / appos (appos chỉ là placeholder — chưa có
// client verify, chưa đưa vào bulk UI mặc định).
const HUB_PRODUCTS = ['doc-helper', 'blueberry', 'blueberry-flow', 'digimar', 'fbads', 'dmos', 'appos'];
// Chỉ 4 product này là entitlement học tập do hub cấp qua bulk/entitlements.
const HUB_APP_PRODUCTS = ['digimar', 'fbads', 'dmos', 'appos'];
const HUB_ROLES = ['student', 'teacher', 'admin'];
function isValidHubProduct(p) { return typeof p === 'string' && HUB_PRODUCTS.includes(p); }
function isValidHubAppProduct(p) { return typeof p === 'string' && HUB_APP_PRODUCTS.includes(p); }
function isValidHubRole(r) { return typeof r === 'string' && HUB_ROLES.includes(r); }
// FBADS: username đăng nhập (không phải email). 3–32 ký tự, bắt đầu bằng
// chữ/số, chỉ chữ/số, dấu gạch dưới, gạch ngang, chấm.
const FBADS_USERNAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{2,31}$/;
function isValidFbadsUsername(u) { return typeof u === 'string' && FBADS_USERNAME_RE.test(u); }
// FBADS chỉ có teacher là cao nhất — không map hub role admin thành admin FBADS.
function isValidRoleForProduct(role, product) {
  if (!isValidHubRole(role)) return false;
  if (product === 'fbads' && role === 'admin') return false;
  return true;
}

// Client secret cho verify server-to-server: mỗi client (digimar, fbads,
// ...) có secret riêng, cấu hình bằng env LICENSE_CLIENT_SECRETS dạng JSON
// {"digimar":"...","fbads":"..."} hoặc danh sách "digimar:secret,fbads:secret".
// Không commit secret, không trả secret trong response/log.
function parseClientSecrets(raw) {
  const out = {};
  if (typeof raw !== 'string' || !raw.trim()) return out;
  const s = raw.trim();
  try {
    const parsed = JSON.parse(s);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      for (const [k, v] of Object.entries(parsed)) {
        if (typeof v === 'string' && v) out[k.trim()] = v;
      }
      return out;
    }
  } catch { /* không phải JSON — thử dạng danh sách */ }
  for (const part of s.split(',')) {
    const i = part.indexOf(':');
    if (i > 0) {
      const id = part.slice(0, i).trim();
      const secret = part.slice(i + 1).trim();
      if (id && secret) out[id] = secret;
    }
  }
  return out;
}

module.exports = { generateKey, normalizeKey, isValidKeyFormat, hashKey, makeLicense, normalizeEmail, isValidEmail, makeEmailLicense, UNLIMITED_EXPIRES_AT, isUnlimitedExpiry, daysRemaining, isUnlimitedDevices, FLOW_PLANS, isValidFlowPlan, makeFlowEmailLicense, HUB_PRODUCTS, HUB_APP_PRODUCTS, HUB_ROLES, isValidHubProduct, isValidHubAppProduct, isValidHubRole, isValidFbadsUsername, isValidRoleForProduct, parseClientSecrets };
