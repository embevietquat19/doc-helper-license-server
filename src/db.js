// Doc Helper License Server 1.5.0 — src/db.js
// (v1.5.0 = 1.4.0 + hàng đợi Muse cho Blueberry Flow v0.2.3 — xem README_SERVER.md)
// Từ 1.5.0: bảng muse_tasks — extension giao việc cho Muse qua server
// (POST /api/flow/muse-tasks), Muse phía chat poll ?status=pending rồi
// trả kết quả về (POST .../result), extension poll GET /:id lấy kết quả.
// Không có auth riêng cho queue này (theo thiết kế v0.2.3): id là chuỗi
// ngẫu nhiên không đoán được; chỉ dùng cho tài khoản của user, theo dõi
// qua bảng admin sau khi deploy.
// SQLite qua node:sqlite (có sẵn từ Node 22+, không cần gói native).
// Lưu key dạng HASH SHA-256 (không lưu key gốc — lộ DB cũng không dùng được
// key). Mỗi key: hạn dùng, trạng thái, số thiết bị tối đa, ghi chú.
// Từ 1.1.0: license có thể gắn EMAIL khách thay vì key rời (cột email;
// license email có prefix 'EMAIL' và key_hash là 1 key ngẫu nhiên đã bỏ
// đi, không ai biết). Bảng devices: 1 dòng / (key, deviceId) — đếm thiết
// bị đã kích hoạt.
// Từ 1.2.0: license KHÔNG GIỚI HẠN — expires_at = 31/12/9999 (mốc
// UNLIMITED_EXPIRES_AT trong keys.js) nghĩa là không hết hạn;
// max_devices = 0 nghĩa là không giới hạn thiết bị (touchDevice luôn OK).
// Từ 1.3.0: license có thêm SỐ ZALO khách (cột zalo) + sửa được thông tin
// khách (updateLicense: zalo, ghi chú, hạn dùng, số thiết bị tối đa).
// Từ 1.4.0: license có thêm PRODUCT ('doc-helper' | 'blueberry' |
// 'blueberry-flow') + PLAN ('free'|'pro'|'vip', chỉ Flow dùng) +
// monthly_quota / used_this_month / month_key (quota tháng của Flow) +
// bảng flow_usage (log từng lần trừ quota). License cũ (tạo trước 1.4.0)
// mặc định product='doc-helper', plan='', quota NULL — hành vi /api/verify
// cũ không đổi: nó chỉ tìm product='doc-helper'.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');

const REPO_ROOT = path.join(__dirname, '..');
// DATA_DIR nên là đường dẫn TUYỆT ĐỐI NGOÀI thư mục code (trên Hostinger:
// một thư mục riêng ngoài application root) để deploy/update code không
// bao giờ chạm tới DB. Để trống chỉ hợp cho chạy local (mặc định ./data).
const DATA_DIR = (process.env.DATA_DIR && process.env.DATA_DIR.trim())
  ? path.resolve(process.env.DATA_DIR.trim())
  : path.join(REPO_ROOT, 'data');
fs.mkdirSync(DATA_DIR, { recursive: true });
const DB_PATH = path.join(DATA_DIR, 'licenses.db');

// Cảnh báo (không chặn khởi động — tránh làm sập live) nếu DATA_DIR nằm
// trong thư mục code: update code bằng cách thay/ghi đè thư mục app có
// thể xóa mất DB. Trên production hãy đặt DATA_DIR ngoài repo.
(function warnIfDataDirInsideRepo() {
  const rel = path.relative(REPO_ROOT, DATA_DIR);
  const insideRepo = rel === ''
    || (rel !== '..' && !rel.startsWith('..' + path.sep) && !path.isAbsolute(rel));
  if (insideRepo) {
    console.log('[license-server] WARNING: DATA_DIR đang nằm TRONG thư mục code (' + DATA_DIR + '). '
      + 'Trên production hãy đặt DATA_DIR là đường dẫn tuyệt đối NGOÀI thư mục repo/app '
      + 'để deploy/update code không làm mất licenses.db.');
  }
})();

const dbExistedBefore = (() => {
  try { return fs.statSync(DB_PATH).size > 0; } catch (e) { return false; }
})();
const db = new DatabaseSync(DB_PATH);

// Sao lưu DB TRƯỚC migration tạo bảng admin_sessions (phiên admin bền
// vững) — chỉ chạy 1 lần, khi DB đã có từ trước mà chưa có bảng đó.
// Dùng VACUUM INTO: bản sao nhất quán kể cả khi DB đang ở chế độ WAL
// (copy thô file .db lúc còn -wal chưa checkpoint có thể thiếu dữ liệu).
// Backup lỗi thì chỉ cảnh báo rồi vẫn chạy tiếp: migration này chỉ THÊM
// bảng mới (additive), không sửa/xóa dữ liệu cũ, nên không đáng làm sập
// server đang live.
(function backupBeforeAdminSessionsMigration() {
  if (!dbExistedBefore) return;
  const exists = db.prepare(
    "SELECT 1 AS x FROM sqlite_master WHERE type = 'table' AND name = 'admin_sessions'"
  ).get();
  if (exists) return;
  try {
    const backupDir = path.join(DATA_DIR, 'backups');
    fs.mkdirSync(backupDir, { recursive: true });
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    const backupPath = path.join(
      backupDir, 'licenses-before-admin-sessions-' + stamp + '-' + process.pid + '.db'
    );
    db.exec("VACUUM INTO '" + backupPath.replace(/'/g, "''") + "'");
    console.log('[license-server] Đã sao lưu DB trước migration admin_sessions: ' + backupPath);
  } catch (e) {
    console.log('[license-server] WARNING: không sao lưu được DB trước migration admin_sessions ('
      + e.message + '). Migration chỉ thêm bảng mới nên vẫn tiếp tục; '
      + 'hãy sao lưu DATA_DIR thủ công càng sớm càng tốt.');
  }
})();
db.exec(`
  CREATE TABLE IF NOT EXISTS licenses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    key_hash TEXT UNIQUE NOT NULL,
    prefix TEXT NOT NULL,
    note TEXT DEFAULT '',
    expires_at INTEGER NOT NULL,
    max_devices INTEGER NOT NULL DEFAULT 2,
    revoked INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    last_used_at INTEGER,
    email TEXT DEFAULT '',
    zalo TEXT DEFAULT '',
    product TEXT NOT NULL DEFAULT 'doc-helper',
    plan TEXT DEFAULT '',
    monthly_quota INTEGER,
    used_this_month INTEGER NOT NULL DEFAULT 0,
    month_key TEXT DEFAULT ''
  );
  CREATE TABLE IF NOT EXISTS devices (
    key_hash TEXT NOT NULL,
    device_id TEXT NOT NULL,
    first_seen_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    PRIMARY KEY (key_hash, device_id)
  );
  CREATE TABLE IF NOT EXISTS flow_usage (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    license_id INTEGER NOT NULL,
    device_id TEXT DEFAULT '',
    units INTEGER NOT NULL,
    kind TEXT DEFAULT '',
    created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS muse_tasks (
    id TEXT PRIMARY KEY,
    task_id TEXT NOT NULL,
    workflow_id TEXT DEFAULT '',
    email TEXT DEFAULT '',
    device_id TEXT DEFAULT '',
    prompt TEXT NOT NULL,
    upstream_text TEXT DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',
    result_text TEXT DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    completed_at INTEGER
  );
  -- Phiên đăng nhập admin bền vững: chỉ lưu HASH SHA-256 của token
  -- (token thô chỉ nằm trong cookie httpOnly của trình duyệt), hạn
  -- 30 ngày trượt — còn sử dụng thì server gia hạn (xem server.js).
  -- Restart/redeploy không còn đăng xuất admin.
  CREATE TABLE IF NOT EXISTS admin_sessions (
    token_hash TEXT PRIMARY KEY,
    created_at INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
  );
`);
// DB cũ (tạo trước 1.1.0) chưa có cột email — thêm vào, đã có thì bỏ qua.
try { db.exec(`ALTER TABLE licenses ADD COLUMN email TEXT DEFAULT ''`); } catch (e) { /* cột đã có */ }
// DB cũ (tạo trước 1.3.0) chưa có cột zalo — thêm vào, đã có thì bỏ qua.
try { db.exec(`ALTER TABLE licenses ADD COLUMN zalo TEXT DEFAULT ''`); } catch (e) { /* cột đã có */ }
// DB cũ (tạo trước 1.4.0) chưa có cột product/plan/quota — thêm vào.
try { db.exec(`ALTER TABLE licenses ADD COLUMN product TEXT NOT NULL DEFAULT 'doc-helper'`); } catch (e) { /* cột đã có */ }
try { db.exec(`ALTER TABLE licenses ADD COLUMN plan TEXT DEFAULT ''`); } catch (e) { /* cột đã có */ }
try { db.exec(`ALTER TABLE licenses ADD COLUMN monthly_quota INTEGER`); } catch (e) { /* cột đã có */ }
try { db.exec(`ALTER TABLE licenses ADD COLUMN used_this_month INTEGER NOT NULL DEFAULT 0`); } catch (e) { /* cột đã có */ }
try { db.exec(`ALTER TABLE licenses ADD COLUMN month_key TEXT DEFAULT ''`); } catch (e) { /* cột đã có */ }
// 1.6.0 (License Hub): cột entitlement trên licenses — additive, không phá
// dữ liệu cũ. role/cohort/fbads_username/source/job_id/bundle_id.
try { db.exec(`ALTER TABLE licenses ADD COLUMN role TEXT NOT NULL DEFAULT 'student'`); } catch (e) { /* cột đã có */ }
try { db.exec(`ALTER TABLE licenses ADD COLUMN cohort_id TEXT DEFAULT ''`); } catch (e) { /* cột đã có */ }
try { db.exec(`ALTER TABLE licenses ADD COLUMN cohort_name TEXT DEFAULT ''`); } catch (e) { /* cột đã có */ }
try { db.exec(`ALTER TABLE licenses ADD COLUMN fbads_username TEXT DEFAULT ''`); } catch (e) { /* cột đã có */ }
try { db.exec(`ALTER TABLE licenses ADD COLUMN source TEXT DEFAULT 'manual'`); } catch (e) { /* cột đã có */ }
try { db.exec(`ALTER TABLE licenses ADD COLUMN job_id INTEGER DEFAULT NULL`); } catch (e) { /* cột đã có */ }
try { db.exec(`ALTER TABLE licenses ADD COLUMN bundle_id TEXT DEFAULT ''`); } catch (e) { /* cột đã có */ }
// Bảng hub mới (1.6.0): danh tính trung tâm, job bulk, row bulk, audit.
db.exec(`
  CREATE TABLE IF NOT EXISTS hub_accounts (
    email TEXT PRIMARY KEY,
    name TEXT NOT NULL DEFAULT '',
    zalo TEXT DEFAULT '',
    note TEXT DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS bulk_jobs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_by TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'dry_run',
    total_rows INTEGER NOT NULL DEFAULT 0,
    ok_rows INTEGER NOT NULL DEFAULT 0,
    error_rows INTEGER NOT NULL DEFAULT 0,
    skipped_rows INTEGER NOT NULL DEFAULT 0,
    input_hash TEXT NOT NULL DEFAULT '',
    options_json TEXT NOT NULL DEFAULT '{}',
    result_summary_json TEXT NOT NULL DEFAULT '{}'
  );
  CREATE TABLE IF NOT EXISTS bulk_job_rows (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job_id INTEGER NOT NULL REFERENCES bulk_jobs(id) ON DELETE CASCADE,
    row_no INTEGER NOT NULL,
    email TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL DEFAULT '',
    products_json TEXT NOT NULL DEFAULT '[]',
    roles_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'pending',
    error_code TEXT DEFAULT '',
    error_message TEXT DEFAULT '',
    created_license_ids_json TEXT NOT NULL DEFAULT '[]',
    created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS hub_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL,
    email TEXT DEFAULT '',
    product TEXT DEFAULT '',
    license_id INTEGER,
    job_id INTEGER,
    detail_json TEXT NOT NULL DEFAULT '{}',
    ip TEXT DEFAULT '',
    created_at INTEGER NOT NULL
  );
`);
// 1.6.0: lưu row bulk đã chuẩn hoá (để commit lại từ jobId giữ đúng dữ
// liệu đã preview ở dry-run: cohort, note, zalo, username FBADS gợi ý).
// Chạy SAU CREATE TABLE bulk_job_rows ở trên.
try { db.exec(`ALTER TABLE bulk_job_rows ADD COLUMN row_json TEXT DEFAULT '{}'`); } catch (e) { /* cột đã có */ }
// Index — PHẢI chạy SAU các ALTER ở trên. Trước đây index trên cột
// product chạy trước khi cột được thêm, nên DB cũ (chưa có cột product)
// crash ngay lúc load với "no such column: product" — đó là lỗi làm
// server live 1.4.0 sập vòng lặp 503 ngày 25/11/2026.
db.exec(`
  CREATE INDEX IF NOT EXISTS idx_licenses_expires ON licenses(expires_at);
  CREATE INDEX IF NOT EXISTS idx_licenses_product ON licenses(product);
  CREATE INDEX IF NOT EXISTS idx_licenses_email_product ON licenses(email, product);
  CREATE INDEX IF NOT EXISTS idx_flow_usage_license ON flow_usage(license_id);
  CREATE INDEX IF NOT EXISTS idx_muse_tasks_status ON muse_tasks(status, created_at);
  CREATE INDEX IF NOT EXISTS idx_muse_tasks_task ON muse_tasks(task_id);
  CREATE INDEX IF NOT EXISTS idx_licenses_job ON licenses(job_id);
  CREATE INDEX IF NOT EXISTS idx_licenses_product_status ON licenses(product, revoked, expires_at);
  CREATE INDEX IF NOT EXISTS idx_bulk_job_rows_job ON bulk_job_rows(job_id);
  CREATE INDEX IF NOT EXISTS idx_hub_audit_license ON hub_audit(license_id, created_at);
  CREATE INDEX IF NOT EXISTS idx_hub_audit_job ON hub_audit(job_id, created_at);
  CREATE INDEX IF NOT EXISTS idx_admin_sessions_expires ON admin_sessions(expires_at);
`);
// Unique (email, product) chỉ cho license đang hoạt động + unique
// fbads_username: bọc try/catch để DB cũ có dữ liệu trùng (nếu có) không
// làm server sập lúc khởi động — trường hợp đó admin xử lý trùng tay rồi
// index sẽ được tạo ở lần khởi động sau.
try {
  db.exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_licenses_email_product_active_unique ON licenses(email, product) WHERE email <> '' AND revoked = 0;`);
} catch (e) { console.log('[license-server] WARNING: không tạo được unique index (email, product) active — DB có thể đang trùng:', e.message); }
try {
  db.exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_licenses_fbads_username_unique ON licenses(fbads_username) WHERE fbads_username <> '';`);
} catch (e) { console.log('[license-server] WARNING: không tạo được unique index fbads_username:', e.message); }
// DB cũ chưa có bảng flow_usage — CREATE TABLE IF NOT EXISTS ở trên đã lo.
// Dọn phiên admin đã hết hạn mỗi lần khởi động (createAdminSession cũng
// dọn, nên bảng không phình theo thời gian).
db.prepare('DELETE FROM admin_sessions WHERE expires_at <= ?').run(Date.now());

function museTaskRow(r) {
  if (!r) return null;
  return {
    id: r.id,
    taskId: r.task_id,
    workflowId: r.workflow_id || '',
    email: r.email || '',
    deviceId: r.device_id || '',
    prompt: r.prompt || '',
    upstreamText: r.upstream_text || '',
    status: r.status || 'pending',
    resultText: r.result_text || '',
    createdAt: r.created_at,
    updatedAt: r.updated_at,
    completedAt: r.completed_at || null,
  };
}

function rowToLicense(r) {
  if (!r) return null;
  return {
    id: r.id,
    prefix: r.prefix,
    email: r.email || '',
    zalo: r.zalo || '',
    note: r.note || '',
    expiresAt: r.expires_at,
    expiresAtISO: new Date(r.expires_at).toISOString(),
    maxDevices: r.max_devices,
    revoked: !!r.revoked,
    createdAt: r.created_at,
    lastUsedAt: r.last_used_at || null,
    // 1.4.0 — tách theo tool:
    product: r.product || 'doc-helper',
    plan: r.plan || '',
    monthlyQuota: (r.monthly_quota === null || r.monthly_quota === undefined) ? null : r.monthly_quota,
    usedThisMonth: r.used_this_month || 0,
    monthKey: r.month_key || '',
    // 1.6.0 — License Hub:
    role: r.role || 'student',
    cohortId: r.cohort_id || '',
    cohortName: r.cohort_name || '',
    fbadsUsername: r.fbads_username || '',
    source: r.source || 'manual',
    jobId: (r.job_id === null || r.job_id === undefined) ? null : r.job_id,
    bundleId: r.bundle_id || ''
  };
}

// Tháng hiện tại dạng YYYY-MM (giờ UTC — đủ cho việc reset quota tháng).
function currentMonthKey() {
  const d = new Date();
  return d.getUTCFullYear() + '-' + String(d.getUTCMonth() + 1).padStart(2, '0');
}
// Nếu license đang ở tháng cũ thì reset used_this_month về 0 (ghi DB luôn).
// Trả về row đã reset (hoặc row gốc nếu đã đúng tháng).
function rollMonthIfNeeded(row) {
  const mk = currentMonthKey();
  if ((row.month_key || '') !== mk) {
    db.prepare('UPDATE licenses SET month_key = ?, used_this_month = 0 WHERE id = ?').run(mk, row.id);
    row.month_key = mk;
    row.used_this_month = 0;
  }
  return row;
}

// Ghi nhận 1 thiết bị dùng license. Trả { ok, deviceCount, reason }:
// - ok=false khi đã đủ số thiết bị tối đa mà deviceId này chưa từng dùng.
// - max_devices = 0 → không giới hạn thiết bị: luôn OK, vẫn đếm để hiển thị.
// Nhận keyHash (từ /api/verify theo key) HOẶC licenseId (từ verify theo
// email — không có key để tính hash từ phía gọi).
function touchDevice(keyHashOrId, deviceId, byId) {
  const now = Date.now();
  const lic = byId
    ? db.prepare('SELECT key_hash, max_devices FROM licenses WHERE id = ?').get(keyHashOrId)
    : db.prepare('SELECT key_hash, max_devices FROM licenses WHERE key_hash = ?').get(keyHashOrId);
  if (!lic) return { ok: false, reason: 'not_found' };
  const keyHash = lic.key_hash;
  const existing = db.prepare(
    'SELECT 1 FROM devices WHERE key_hash = ? AND device_id = ?'
  ).get(keyHash, deviceId);
  if (existing) {
    db.prepare(
      'UPDATE devices SET last_seen_at = ? WHERE key_hash = ? AND device_id = ?'
    ).run(now, keyHash, deviceId);
    db.prepare('UPDATE licenses SET last_used_at = ? WHERE key_hash = ?').run(now, keyHash);
    const n = db.prepare('SELECT COUNT(*) AS n FROM devices WHERE key_hash = ?').get(keyHash).n;
    return { ok: true, deviceCount: n };
  }
  const count = db.prepare('SELECT COUNT(*) AS n FROM devices WHERE key_hash = ?').get(keyHash).n;
  if (lic.max_devices !== 0 && count >= lic.max_devices) return { ok: false, reason: 'device_limit', deviceCount: count };
  db.prepare(
    'INSERT INTO devices (key_hash, device_id, first_seen_at, last_seen_at) VALUES (?, ?, ?, ?)'
  ).run(keyHash, deviceId, now, now);
  db.prepare('UPDATE licenses SET last_used_at = ? WHERE key_hash = ?').run(now, keyHash);
  return { ok: true, deviceCount: count + 1 };
}

module.exports = {
  db,
  DB_PATH,
  DATA_DIR,
  // ---- Phiên admin bền vững (token_hash = SHA-256 của token cookie) ----
  createAdminSession(tokenHash, expiresAt, now) {
    const t = Number.isFinite(now) ? now : Date.now();
    db.prepare('DELETE FROM admin_sessions WHERE expires_at <= ?').run(t);
    db.prepare(
      'INSERT INTO admin_sessions (token_hash, created_at, last_seen_at, expires_at) VALUES (?, ?, ?, ?)'
    ).run(tokenHash, t, t, expiresAt);
  },
  getAdminSession(tokenHash) {
    const r = db.prepare(
      'SELECT token_hash, created_at, last_seen_at, expires_at FROM admin_sessions WHERE token_hash = ?'
    ).get(tokenHash);
    return r ? {
      tokenHash: r.token_hash, createdAt: r.created_at,
      lastSeenAt: r.last_seen_at, expiresAt: r.expires_at
    } : null;
  },
  // Gia hạn trượt: chỉ cập nhật khi phiên còn hạn. Trả true nếu đã ghi.
  touchAdminSession(tokenHash, expiresAt, now) {
    const t = Number.isFinite(now) ? now : Date.now();
    const r = db.prepare(
      'UPDATE admin_sessions SET last_seen_at = ?, expires_at = ? WHERE token_hash = ? AND expires_at > ?'
    ).run(t, expiresAt, tokenHash, t);
    return r.changes > 0;
  },
  deleteAdminSession(tokenHash) {
    return db.prepare('DELETE FROM admin_sessions WHERE token_hash = ?').run(tokenHash).changes > 0;
  },
  pruneExpiredAdminSessions(now) {
    const t = Number.isFinite(now) ? now : Date.now();
    return db.prepare('DELETE FROM admin_sessions WHERE expires_at <= ?').run(t).changes;
  },
  createLicense({ keyHash, prefix, note, expiresAt, maxDevices, email, zalo, product, plan, monthlyQuota, role, cohortId, cohortName, fbadsUsername, source, jobId, bundleId }) {
    const now = Date.now();
    const prod = product || 'doc-helper';
    const r = db.prepare(
      'INSERT INTO licenses (key_hash, prefix, note, expires_at, max_devices, created_at, email, zalo, product, plan, monthly_quota, used_this_month, month_key, role, cohort_id, cohort_name, fbads_username, source, job_id, bundle_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?, ?)'
    ).run(keyHash, prefix, note || '', expiresAt, maxDevices, now, email || '', zalo || '', prod, plan || '', (monthlyQuota === undefined ? null : monthlyQuota), currentMonthKey(), role || 'student', cohortId || '', cohortName || '', fbadsUsername || '', source || 'manual', (jobId === undefined ? null : jobId), bundleId || '');
    return rowToLicense(db.prepare('SELECT * FROM licenses WHERE id = ?').get(r.lastInsertRowid));
  },
  // Sửa thông tin khách: chỉ cập nhật các trường có trong patch
  // (zalo, note, expiresAt, maxDevices + 1.4.0: plan, monthlyQuota, product).
  // Trả license đã sửa, hoặc null nếu không có license nào mang id đó.
  // Patch rỗng → trả nguyên bản.
  updateLicense(id, patch) {
    const row = db.prepare('SELECT * FROM licenses WHERE id = ?').get(id);
    if (!row) return null;
    const fields = [];
    const vals = [];
    if (typeof patch.zalo === 'string') { fields.push('zalo = ?'); vals.push(patch.zalo); }
    if (typeof patch.note === 'string') { fields.push('note = ?'); vals.push(patch.note); }
    if (Number.isFinite(patch.expiresAt)) { fields.push('expires_at = ?'); vals.push(patch.expiresAt); }
    if (Number.isFinite(patch.maxDevices)) { fields.push('max_devices = ?'); vals.push(patch.maxDevices); }
    if (typeof patch.product === 'string' && patch.product) { fields.push('product = ?'); vals.push(patch.product); }
    if (typeof patch.plan === 'string') { fields.push('plan = ?'); vals.push(patch.plan); }
    if (patch.monthlyQuota === null || Number.isFinite(patch.monthlyQuota)) { fields.push('monthly_quota = ?'); vals.push(patch.monthlyQuota); }
    // 1.6.0 — License Hub:
    if (typeof patch.role === 'string' && patch.role) { fields.push('role = ?'); vals.push(patch.role); }
    if (typeof patch.cohortId === 'string') { fields.push('cohort_id = ?'); vals.push(patch.cohortId); }
    if (typeof patch.cohortName === 'string') { fields.push('cohort_name = ?'); vals.push(patch.cohortName); }
    if (typeof patch.fbadsUsername === 'string') { fields.push('fbads_username = ?'); vals.push(patch.fbadsUsername); }
    if (typeof patch.source === 'string' && patch.source) { fields.push('source = ?'); vals.push(patch.source); }
    if (patch.jobId === null || Number.isFinite(patch.jobId)) { fields.push('job_id = ?'); vals.push(patch.jobId); }
    if (typeof patch.bundleId === 'string') { fields.push('bundle_id = ?'); vals.push(patch.bundleId); }
    if (Number.isFinite(patch.usedThisMonth) && patch.usedThisMonth >= 0) { fields.push('used_this_month = ?'); vals.push(Math.floor(patch.usedThisMonth)); }
    if (typeof patch.monthKey === 'string') { fields.push('month_key = ?'); vals.push(patch.monthKey); }
    if (fields.length) {
      vals.push(id);
      db.prepare(`UPDATE licenses SET ${fields.join(', ')} WHERE id = ?`).run(...vals);
    }
    const lic = rowToLicense(db.prepare('SELECT * FROM licenses WHERE id = ?').get(id));
    lic.deviceCount = db.prepare('SELECT COUNT(*) AS n FROM devices WHERE key_hash = ?').get(row.key_hash).n;
    return lic;
  },
  // product: lọc theo tool. Mặc định 'doc-helper' để /api/verify cũ (và
  // test cũ) không bao giờ vô tình tra trúng license Flow/Blueberry.
  findLicenseByHash(keyHash, product) {
    const prod = product || 'doc-helper';
    return rowToLicense(db.prepare('SELECT * FROM licenses WHERE key_hash = ? AND product = ?').get(keyHash, prod));
  },
  // Tìm license theo email (email đã chuẩn hoá thường). Trả về bản mới nhất
  // nếu có nhiều bản (ví dụ gia hạn tạo bản mới mà chưa xóa bản cũ).
  // product mặc định 'doc-helper' — cùng 1 email có thể có license ở cả
  // Doc Helper và Flow, đó là 2 bản riêng, không lẫn nhau.
  findLicenseByEmail(email, product) {
    const prod = product || 'doc-helper';
    const row = db.prepare(
      'SELECT * FROM licenses WHERE email = ? AND product = ? ORDER BY id DESC LIMIT 1'
    ).get(email || '', prod);
    return row ? rowToLicense(rollMonthIfNeeded(row)) : null;
  },
  findFlowLicenseById(id) {
    const row = db.prepare('SELECT * FROM licenses WHERE id = ? AND product = ?').get(id, 'blueberry-flow');
    return row ? rowToLicense(rollMonthIfNeeded(row)) : null;
  },
  listLicenses(product) {
    const rows = product
      ? db.prepare('SELECT * FROM licenses WHERE product = ? ORDER BY id DESC').all(product)
      : db.prepare('SELECT * FROM licenses ORDER BY id DESC').all();
    return rows.map((r) => {
      const l = rowToLicense(r);
      l.deviceCount = db.prepare('SELECT COUNT(*) AS n FROM devices WHERE key_hash = ?').get(r.key_hash).n;
      return l;
    });
  },
  revokeLicense(id, revoked) {
    const r = db.prepare('UPDATE licenses SET revoked = ? WHERE id = ?').run(revoked ? 1 : 0, id);
    return r.changes > 0;
  },
  deleteLicense(id) {
    const row = db.prepare('SELECT key_hash FROM licenses WHERE id = ?').get(id);
    if (!row) return false;
    db.prepare('DELETE FROM devices WHERE key_hash = ?').run(row.key_hash);
    const r = db.prepare('DELETE FROM licenses WHERE id = ?').run(id);
    return r.changes > 0;
  },
  touchDevice,
  // Đếm thiết bị theo ID license (dùng cho license email — không có key
  // để tính hash từ phía gọi).
  touchDeviceByLicenseId(id, deviceId) {
    return touchDevice(id, deviceId, true);
  },
  stats(product) {
    const where = product ? ' AND product = ?' : '';
    const args = product ? [product] : [];
    const total = db.prepare(`SELECT COUNT(*) AS n FROM licenses WHERE 1=1${where}`).get(...args).n;
    const active = db.prepare(
      `SELECT COUNT(*) AS n FROM licenses WHERE revoked = 0 AND expires_at > ?${where}`
    ).get(Date.now(), ...args).n;
    const expired = db.prepare(
      `SELECT COUNT(*) AS n FROM licenses WHERE revoked = 0 AND expires_at <= ?${where}`
    ).get(Date.now(), ...args).n;
    const revoked = db.prepare(`SELECT COUNT(*) AS n FROM licenses WHERE revoked = 1${where}`).get(...args).n;
    return { total, active, expired, revoked };
  },
  // ---- Blueberry Flow (1.4.0): trừ quota tháng ----
  // Trả { ok:true, license } khi trừ được, hoặc { ok:false, reason } khi
  // license không tồn tại / bị khóa / hết hạn / hết quota. DatabaseSync
  // chạy đồng bộ nên đọc-kiểm-tra-ghi trong 1 lượt là nguyên tử trong
  // process này (không có 2 request chen nhau giữa chừng).
  // units: 1 (text/ảnh) hoặc 5 (video). kind: 'text'|'image'|'video'.
  consumeFlowQuota(licenseId, units, deviceId, kind) {
    const row = db.prepare('SELECT * FROM licenses WHERE id = ? AND product = ?').get(licenseId, 'blueberry-flow');
    if (!row) return { ok: false, reason: 'invalid' };
    if (row.revoked) return { ok: false, reason: 'revoked', license: rowToLicense(row) };
    if (row.expires_at <= Date.now()) return { ok: false, reason: 'expired', license: rowToLicense(row) };
    rollMonthIfNeeded(row);
    const quota = row.monthly_quota; // null = không giới hạn (VIP)
    const used = row.used_this_month || 0;
    if (quota !== null && quota !== undefined && used + units > quota) {
      return { ok: false, reason: 'quota_exceeded', license: rowToLicense(row), remaining: Math.max(0, quota - used) };
    }
    const now = Date.now();
    db.prepare('UPDATE licenses SET used_this_month = used_this_month + ?, last_used_at = ? WHERE id = ?').run(units, now, licenseId);
    db.prepare('INSERT INTO flow_usage (license_id, device_id, units, kind, created_at) VALUES (?, ?, ?, ?, ?)').run(licenseId, deviceId || '', units, kind || '', now);
    const lic = rowToLicense(db.prepare('SELECT * FROM licenses WHERE id = ?').get(licenseId));
    return { ok: true, license: lic, remaining: (lic.monthlyQuota === null ? null : lic.monthlyQuota - lic.usedThisMonth) };
  },
  listFlowUsage(licenseId, limit) {
    const n = Number.isFinite(limit) && limit > 0 && limit <= 500 ? Math.floor(limit) : 100;
    const rows = licenseId
      ? db.prepare('SELECT * FROM flow_usage WHERE license_id = ? ORDER BY id DESC LIMIT ?').all(licenseId, n)
      : db.prepare('SELECT * FROM flow_usage ORDER BY id DESC LIMIT ?').all(n);
    return rows.map((r) => ({ id: r.id, licenseId: r.license_id, deviceId: r.device_id, units: r.units, kind: r.kind || '', createdAt: r.created_at }));
  },
  flowStats() {
    const mk = currentMonthKey();
    const byPlan = db.prepare(
      `SELECT plan, COUNT(*) AS n, COALESCE(SUM(used_this_month),0) AS used FROM licenses WHERE product = 'blueberry-flow' GROUP BY plan`
    ).all();
    const monthUsage = db.prepare(
      `SELECT COALESCE(SUM(units),0) AS units, COUNT(*) AS runs FROM flow_usage WHERE created_at >= ?`
    ).get(Date.now() - 30 * 24 * 60 * 60 * 1000);
    return { monthKey: mk, byPlan, monthUsage };
  },
  // ---- Hàng đợi Muse (1.5.0, Blueberry Flow v0.2.3) ----
  // id: chuỗi ngẫu nhiên 'mt_...' do server cấp (không đoán được).
  // task_id: id task trong extension (dùng để idempotency: POST lại cùng
  // task_id khi task còn pending thì trả về bản cũ, không tạo trùng).
  // status: 'pending' | 'done' | 'failed'. result_text chỉ có khi done.
  createMuseTask({ id, taskId, workflowId, email, deviceId, prompt, upstreamText }) {
    const now = Date.now();
    db.prepare(
      'INSERT INTO muse_tasks (id, task_id, workflow_id, email, device_id, prompt, upstream_text, status, result_text, created_at, updated_at, completed_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL)'
    ).run(id, taskId, workflowId || '', email || '', deviceId || '', prompt, upstreamText || '', 'pending', '', now, now);
    return this.getMuseTask(id);
  },
  getMuseTask(id) {
    const r = db.prepare('SELECT * FROM muse_tasks WHERE id = ?').get(id);
    return r ? museTaskRow(r) : null;
  },
  findPendingMuseTaskByTaskId(taskId) {
    const r = db.prepare(
      "SELECT * FROM muse_tasks WHERE task_id = ? AND status = 'pending' ORDER BY created_at DESC LIMIT 1"
    ).get(taskId);
    return r ? museTaskRow(r) : null;
  },
  listMuseTasks(status, limit) {
    const n = Number.isFinite(limit) && limit > 0 && limit <= 500 ? Math.floor(limit) : 100;
    const rows = status
      ? db.prepare('SELECT * FROM muse_tasks WHERE status = ? ORDER BY created_at ASC LIMIT ?').all(status, n)
      : db.prepare('SELECT * FROM muse_tasks ORDER BY created_at DESC LIMIT ?').all(n);
    return rows.map(museTaskRow);
  },
  // Chỉ task pending mới nhận kết quả. Trả { ok:true, task } hoặc
  // { ok:false, reason:'not_found'|'already_done' }.
  completeMuseTask(id, resultText) {
    const row = db.prepare('SELECT * FROM muse_tasks WHERE id = ?').get(id);
    if (!row) return { ok: false, reason: 'not_found' };
    if (row.status !== 'pending') return { ok: false, reason: 'already_done', task: museTaskRow(row) };
    const now = Date.now();
    db.prepare(
      "UPDATE muse_tasks SET status = 'done', result_text = ?, updated_at = ?, completed_at = ? WHERE id = ?"
    ).run(resultText, now, now, id);
    return { ok: true, task: this.getMuseTask(id) };
  },
  countMuseTasksByStatus() {
    const rows = db.prepare('SELECT status, COUNT(*) AS n FROM muse_tasks GROUP BY status').all();
    const out = { pending: 0, done: 0, failed: 0 };
    rows.forEach((r) => { out[r.status] = r.n; });
    return out;
  },
  // ---- License Hub (1.6.0) ----
  // License đang hoạt động (revoked=0) mới nhất cho (email, product).
  findActiveLicenseByEmail(email, product) {
    const row = db.prepare(
      'SELECT * FROM licenses WHERE email = ? AND product = ? AND revoked = 0 ORDER BY id DESC LIMIT 1'
    ).get(email || '', product || 'doc-helper');
    return row ? rowToLicense(rollMonthIfNeeded(row)) : null;
  },
  findLicenseById(id) {
    const row = db.prepare('SELECT * FROM licenses WHERE id = ?').get(id);
    return row ? rowToLicense(rollMonthIfNeeded(row)) : null;
  },
  findLicenseByFbadsUsername(username) {
    if (!username) return null;
    const row = db.prepare(
      'SELECT * FROM licenses WHERE fbads_username = ? ORDER BY id DESC LIMIT 1'
    ).get(username);
    return row ? rowToLicense(row) : null;
  },
  // Danh sách (email|product) đang hoạt động — dùng để validate bulk.
  listActiveEntitlementKeys() {
    const rows = db.prepare(
      "SELECT email, product FROM licenses WHERE revoked = 0 AND email <> ''"
    ).all();
    return new Set(rows.map((r) => r.email + '|' + r.product));
  },
  listFbadsUsernames() {
    const rows = db.prepare(
      "SELECT fbads_username FROM licenses WHERE fbads_username <> ''"
    ).all();
    return new Set(rows.map((r) => String(r.fbads_username).toLowerCase()));
  },
  // Danh tính trung tâm: 1 email = 1 hub_account.
  upsertHubAccount(email, { name, zalo, note } = {}) {
    const now = Date.now();
    const existing = db.prepare('SELECT * FROM hub_accounts WHERE email = ?').get(email);
    if (existing) {
      db.prepare(
        'UPDATE hub_accounts SET name = ?, zalo = ?, note = ?, updated_at = ? WHERE email = ?'
      ).run(
        typeof name === 'string' && name ? name : existing.name,
        typeof zalo === 'string' ? zalo : (existing.zalo || ''),
        typeof note === 'string' ? note : (existing.note || ''),
        now, email
      );
    } else {
      db.prepare(
        'INSERT INTO hub_accounts (email, name, zalo, note, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?)'
      ).run(email, name || '', zalo || '', note || '', now, now);
    }
    return db.prepare('SELECT * FROM hub_accounts WHERE email = ?').get(email);
  },
  getHubAccount(email) {
    return db.prepare('SELECT * FROM hub_accounts WHERE email = ?').get(email || '') || null;
  },
  // ---- Bulk jobs ----
  createBulkJob({ createdBy, totalRows, okRows, errorRows, skippedRows, inputHash, options, rows }) {
    const now = Date.now();
    const r = db.prepare(
      'INSERT INTO bulk_jobs (created_by, created_at, status, total_rows, ok_rows, error_rows, skipped_rows, input_hash, options_json, result_summary_json) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
    ).run(createdBy || '', now, 'dry_run', totalRows || 0, okRows || 0, errorRows || 0, skippedRows || 0, inputHash || '', JSON.stringify(options || {}), '{}');
    const jobId = Number(r.lastInsertRowid);
    if (Array.isArray(rows)) {
      for (const row of rows) {
        db.prepare(
          'INSERT INTO bulk_job_rows (job_id, row_no, email, name, products_json, roles_json, status, error_code, error_message, created_license_ids_json, row_json, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
        ).run(jobId, row.rowNo || 0, row.email || '', row.name || '', JSON.stringify(row.products || []), JSON.stringify(row.roles || {}), row.status || 'pending', row.errorCode || '', row.errorMessage || '', JSON.stringify(row.createdLicenseIds || []), JSON.stringify(row.rowJson || {}), now);
      }
    }
    return this.getBulkJob(jobId);
  },
  getBulkJob(id) {
    const row = db.prepare('SELECT * FROM bulk_jobs WHERE id = ?').get(id);
    if (!row) return null;
    return {
      id: row.id, createdBy: row.created_by, createdAt: row.created_at, status: row.status,
      totalRows: row.total_rows, okRows: row.ok_rows, errorRows: row.error_rows,
      skippedRows: row.skipped_rows, inputHash: row.input_hash,
      options: JSON.parse(row.options_json || '{}'),
      resultSummary: JSON.parse(row.result_summary_json || '{}'),
      rows: this.listBulkJobRows(row.id),
    };
  },
  listBulkJobs(limit) {
    const n = Number.isFinite(limit) && limit > 0 && limit <= 200 ? Math.floor(limit) : 50;
    const rows = db.prepare('SELECT * FROM bulk_jobs ORDER BY id DESC LIMIT ?').all(n);
    return rows.map((row) => ({
      id: row.id, createdBy: row.created_by, createdAt: row.created_at, status: row.status,
      totalRows: row.total_rows, okRows: row.ok_rows, errorRows: row.error_rows,
      skippedRows: row.skipped_rows, inputHash: row.input_hash,
      options: JSON.parse(row.options_json || '{}'),
      resultSummary: JSON.parse(row.result_summary_json || '{}'),
    }));
  },
  updateBulkJob(id, { status, okRows, errorRows, skippedRows, resultSummary }) {
    const fields = [];
    const vals = [];
    if (typeof status === 'string') { fields.push('status = ?'); vals.push(status); }
    if (Number.isFinite(okRows)) { fields.push('ok_rows = ?'); vals.push(okRows); }
    if (Number.isFinite(errorRows)) { fields.push('error_rows = ?'); vals.push(errorRows); }
    if (Number.isFinite(skippedRows)) { fields.push('skipped_rows = ?'); vals.push(skippedRows); }
    if (resultSummary !== undefined) { fields.push('result_summary_json = ?'); vals.push(JSON.stringify(resultSummary)); }
    if (fields.length) {
      vals.push(id);
      db.prepare(`UPDATE bulk_jobs SET ${fields.join(', ')} WHERE id = ?`).run(...vals);
    }
    return this.getBulkJob(id);
  },
  listBulkJobRows(jobId) {
    const rows = db.prepare('SELECT * FROM bulk_job_rows WHERE job_id = ? ORDER BY row_no ASC').all(jobId);
    return rows.map((r) => ({
      id: r.id, jobId: r.job_id, rowNo: r.row_no, email: r.email, name: r.name,
      products: JSON.parse(r.products_json || '[]'),
      roles: JSON.parse(r.roles_json || '{}'),
      status: r.status, errorCode: r.error_code || '', errorMessage: r.error_message || '',
      createdLicenseIds: JSON.parse(r.created_license_ids_json || '[]'),
      rowJson: JSON.parse(r.row_json || '{}'),
      createdAt: r.created_at,
    }));
  },
  updateBulkJobRow(id, { status, errorCode, errorMessage, createdLicenseIds }) {
    const fields = [];
    const vals = [];
    if (typeof status === 'string') { fields.push('status = ?'); vals.push(status); }
    if (errorCode !== undefined) { fields.push('error_code = ?'); vals.push(errorCode || ''); }
    if (errorMessage !== undefined) { fields.push('error_message = ?'); vals.push(errorMessage || ''); }
    if (createdLicenseIds !== undefined) { fields.push('created_license_ids_json = ?'); vals.push(JSON.stringify(createdLicenseIds)); }
    if (fields.length) {
      vals.push(id);
      db.prepare(`UPDATE bulk_job_rows SET ${fields.join(', ')} WHERE id = ?`).run(...vals);
    }
  },
  // ---- Audit (không ghi mật khẩu/secret/key gốc) ----
  audit({ actor, action, email, product, licenseId, jobId, detail, ip }) {
    const r = db.prepare(
      'INSERT INTO hub_audit (actor, action, email, product, license_id, job_id, detail_json, ip, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)'
    ).run(actor || '', action, email || '', product || '', licenseId || null, jobId || null, JSON.stringify(detail || {}), ip || '', Date.now());
    return Number(r.lastInsertRowid);
  },
  listAudit({ licenseId, jobId, limit } = {}) {
    const n = Number.isFinite(limit) && limit > 0 && limit <= 500 ? Math.floor(limit) : 100;
    let rows;
    if (licenseId) rows = db.prepare('SELECT * FROM hub_audit WHERE license_id = ? ORDER BY id DESC LIMIT ?').all(licenseId, n);
    else if (jobId) rows = db.prepare('SELECT * FROM hub_audit WHERE job_id = ? ORDER BY id DESC LIMIT ?').all(jobId, n);
    else rows = db.prepare('SELECT * FROM hub_audit ORDER BY id DESC LIMIT ?').all(n);
    return rows.map((r) => ({
      id: r.id, actor: r.actor, action: r.action, email: r.email || '', product: r.product || '',
      licenseId: r.license_id, jobId: r.job_id,
      detail: JSON.parse(r.detail_json || '{}'), ip: r.ip || '', createdAt: r.created_at,
    }));
  },
  currentMonthKey,
  rollMonthIfNeeded
};
