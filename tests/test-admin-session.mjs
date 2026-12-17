// Phiên admin bền vững (bảng admin_sessions) + an toàn DATA_DIR.
// Spawn server.js thật trên DATA_DIR tạm: login/logout, restart process
// vẫn giữ phiên, hết hạn bị từ chối + bị dọn, gia hạn trượt 30 ngày có
// throttle ghi DB, cookie httpOnly/SameSite=Lax/Secure, DB chỉ lưu hash
// token, backup trước migration, cảnh báo DATA_DIR trong thư mục code.
// Không chạm DB thật, không deploy gì.
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn, spawnSync } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'admin-session-test-'));
const dataDir = path.join(tmpDir, 'data');
const dbPath = path.join(dataDir, 'licenses.db');
const PASSWORD = 'Test-Admin-Session-123';
const TTL_MS = 30 * 24 * 60 * 60 * 1000;

let pass = 0, fail = 0;
function check(name, ok, extra) {
  if (ok) { pass++; console.log('PASS', name); }
  else { fail++; console.log('FAIL', name, extra === undefined ? '' : JSON.stringify(extra)); }
}
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');

function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.listen(0, '127.0.0.1', () => {
      const port = srv.address().port;
      srv.close(() => resolve(port));
    });
    srv.on('error', reject);
  });
}

async function startServer(extraEnv = {}) {
  const port = await freePort();
  const child = spawn(process.execPath, [path.join(ROOT, 'server.js')], {
    cwd: ROOT,
    env: {
      ...process.env,
      PORT: String(port),
      DATA_DIR: dataDir,
      ADMIN_PASSWORD: PASSWORD,
      NODE_ENV: 'test',
      ...extraEnv
    },
    stdio: ['ignore', 'pipe', 'pipe']
  });
  let logs = '';
  child.stdout.on('data', (d) => { logs += d; });
  child.stderr.on('data', (d) => { logs += d; });
  const base = `http://127.0.0.1:${port}`;
  const deadline = Date.now() + 15000;
  for (;;) {
    if (child.exitCode !== null) throw new Error('server thoát sớm: ' + logs);
    try {
      const r = await fetch(base + '/');
      if (r.ok) break;
    } catch (e) { /* chưa lên */ }
    if (Date.now() > deadline) throw new Error('server không lên kịp: ' + logs);
    await new Promise((r) => setTimeout(r, 100));
  }
  return { child, base, logs: () => logs };
}

async function stopServer(child) {
  if (child.exitCode !== null) return;
  child.kill('SIGTERM');
  await Promise.race([
    new Promise((r) => child.on('exit', r)),
    new Promise((r) => setTimeout(r, 5000)).then(() => child.kill('SIGKILL'))
  ]);
}

async function req(base, p, opts = {}) {
  const { headers: extra = {}, ...rest } = opts;
  const r = await fetch(base + p, {
    headers: { 'Content-Type': 'application/json', ...extra },
    ...rest
  });
  return {
    status: r.status,
    data: await r.json().catch(() => ({})),
    setCookie: r.headers.get('set-cookie') || ''
  };
}
const login = (base, pw = PASSWORD) =>
  req(base, '/api/admin/login', { method: 'POST', body: JSON.stringify({ password: pw }) });
const stats = (base, cookie, headers = {}) =>
  req(base, '/api/admin/stats', { headers: { ...(cookie ? { Cookie: cookie } : {}), ...headers } });

function withDb(fn) {
  const db = new DatabaseSync(dbPath);
  try { return fn(db); } finally { db.close(); }
}
const sessionRow = (token) => withDb((db) =>
  db.prepare('SELECT * FROM admin_sessions WHERE token_hash = ?').get(sha256(token)) || null);
const backupFiles = () => {
  const dir = path.join(dataDir, 'backups');
  return fs.existsSync(dir) ? fs.readdirSync(dir).filter((f) => f.endsWith('.db')) : [];
};

// ---------- DB cũ (trước bản này): chưa có admin_sessions ----------
// Tạo DB "cũ" tối thiểu có 1 license để kiểm chứng migration additive +
// backup trước migration + dữ liệu cũ còn nguyên.
fs.mkdirSync(dataDir, { recursive: true });
{
  const old = new DatabaseSync(dbPath);
  old.exec(`CREATE TABLE licenses (
    id INTEGER PRIMARY KEY AUTOINCREMENT, key_hash TEXT UNIQUE NOT NULL,
    prefix TEXT NOT NULL, note TEXT DEFAULT '', expires_at INTEGER NOT NULL,
    max_devices INTEGER NOT NULL DEFAULT 2, revoked INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL, last_used_at INTEGER
  );`);
  old.prepare('INSERT INTO licenses (key_hash, prefix, expires_at, created_at) VALUES (?, ?, ?, ?)')
    .run(sha256('legacy-key'), 'TLV-LEGACY', Date.now() + TTL_MS, Date.now());
  old.close();
}

let srv = await startServer();
try {
  check('migration: DB cũ được backup trước khi tạo admin_sessions (1 file trong backups/)',
    backupFiles().length === 1, backupFiles());
  {
    const backup = new DatabaseSync(path.join(dataDir, 'backups', backupFiles()[0]), { readOnly: true });
    const hasSessions = backup.prepare(
      "SELECT 1 AS x FROM sqlite_master WHERE type='table' AND name='admin_sessions'").get();
    const legacy = backup.prepare('SELECT COUNT(*) AS n FROM licenses').get().n;
    backup.close();
    check('backup: là bản TRƯỚC migration (chưa có admin_sessions, còn license cũ)',
      !hasSessions && legacy === 1);
  }
  check('migration: bảng admin_sessions đã được tạo, license cũ còn nguyên',
    withDb((db) => !!db.prepare(
      "SELECT 1 AS x FROM sqlite_master WHERE type='table' AND name='admin_sessions'").get()
      && db.prepare('SELECT COUNT(*) AS n FROM licenses').get().n === 1));
  check('DATA_DIR ngoài repo: không cảnh báo DATA_DIR trong code',
    !srv.logs().includes('DATA_DIR đang nằm TRONG'));

  // ---------- Login ----------
  const bad = await login(srv.base, 'sai-mat-khau');
  check('login sai mật khẩu → 401', bad.status === 401);
  const good = await login(srv.base);
  const token = (good.setCookie.match(/admin_token=([0-9a-f]{64})/) || [])[1] || '';
  const cookie = 'admin_token=' + token;
  check('login đúng → 200 + cookie admin_token 64 hex', good.status === 200 && !!token, good);
  check('cookie: HttpOnly + SameSite=Lax + Path=/ + Max-Age 30 ngày',
    /HttpOnly/i.test(good.setCookie) && /SameSite=Lax/i.test(good.setCookie)
    && /Path=\//.test(good.setCookie) && good.setCookie.includes('Max-Age=2592000'),
    good.setCookie);
  check('cookie: http thường (không production) thì chưa có Secure',
    !/;\s*Secure/i.test(good.setCookie), good.setCookie);

  const row = sessionRow(token);
  check('DB: phiên lưu theo HASH SHA-256 của token, hạn ~30 ngày',
    !!row && row.token_hash === sha256(token) && row.token_hash !== token
    && Math.abs(row.expires_at - (Date.now() + TTL_MS)) < 60 * 1000, row);
  check('DB: file licenses.db không chứa token thô',
    !fs.readFileSync(dbPath).includes(Buffer.from(token)));

  check('stats chưa đăng nhập → 401', (await stats(srv.base, null)).status === 401);
  check('stats với cookie → 200', (await stats(srv.base, cookie)).status === 200);
  check('stats với header x-admin-token → 200',
    (await stats(srv.base, null, { 'x-admin-token': token })).status === 200);
  check('stats với token lạ → 401',
    (await stats(srv.base, 'admin_token=' + '0'.repeat(64))).status === 401);

  // ---------- Restart process: phiên vẫn còn ----------
  await stopServer(srv.child);
  srv = await startServer();
  check('restart: cookie cũ vẫn đăng nhập được (phiên bền vững trong DB)',
    (await stats(srv.base, cookie)).status === 200);
  check('restart: migration idempotent — không backup thêm lần nữa',
    backupFiles().length === 1, backupFiles());

  // ---------- Gia hạn trượt + throttle ----------
  const twoHoursAgo = Date.now() - 2 * 60 * 60 * 1000;
  withDb((db) => db.prepare(
    'UPDATE admin_sessions SET last_seen_at = ?, expires_at = ? WHERE token_hash = ?')
    .run(twoHoursAgo, Date.now() + 24 * 60 * 60 * 1000, sha256(token)));
  const refreshed = await stats(srv.base, cookie);
  const rowAfterRefresh = sessionRow(token);
  check('gia hạn: còn sử dụng → refresh cookie cùng token, Max-Age 30 ngày',
    refreshed.status === 200 && refreshed.setCookie.includes('admin_token=' + token)
    && refreshed.setCookie.includes('Max-Age=2592000'), refreshed.setCookie);
  check('gia hạn: expires_at trong DB được đẩy thêm ~30 ngày từ bây giờ',
    Math.abs(rowAfterRefresh.expires_at - (Date.now() + TTL_MS)) < 60 * 1000
    && Math.abs(rowAfterRefresh.last_seen_at - Date.now()) < 60 * 1000, rowAfterRefresh);
  const again = await stats(srv.base, cookie);
  check('throttle: request ngay sau đó không ghi DB / không refresh cookie nữa',
    again.status === 200 && !again.setCookie.includes('admin_token=')
    && sessionRow(token).expires_at === rowAfterRefresh.expires_at, again.setCookie);

  // ---------- Secure khi HTTPS (qua proxy) ----------
  withDb((db) => db.prepare('UPDATE admin_sessions SET last_seen_at = ? WHERE token_hash = ?')
    .run(twoHoursAgo, sha256(token)));
  const httpsRefresh = await stats(srv.base, cookie, { 'x-forwarded-proto': 'https' });
  check('cookie refresh qua HTTPS (x-forwarded-proto) có Secure + HttpOnly + SameSite=Lax',
    /;\s*Secure/i.test(httpsRefresh.setCookie) && /HttpOnly/i.test(httpsRefresh.setCookie)
    && /SameSite=Lax/i.test(httpsRefresh.setCookie), httpsRefresh.setCookie);

  // ---------- Hết hạn bị từ chối + bị dọn ----------
  withDb((db) => db.prepare('UPDATE admin_sessions SET expires_at = ? WHERE token_hash = ?')
    .run(Date.now() - 1000, sha256(token)));
  check('hết hạn: cookie quá hạn → 401', (await stats(srv.base, cookie)).status === 401);
  check('hết hạn: dòng phiên quá hạn bị xóa khỏi DB', sessionRow(token) === null);

  // Phiên hết hạn còn sót bị dọn lúc khởi động.
  withDb((db) => db.prepare(
    'INSERT INTO admin_sessions (token_hash, created_at, last_seen_at, expires_at) VALUES (?, ?, ?, ?)')
    .run(sha256('expired-leftover'), twoHoursAgo, twoHoursAgo, Date.now() - 1000));
  await stopServer(srv.child);
  srv = await startServer();
  check('khởi động: phiên hết hạn còn sót bị dọn sạch',
    withDb((db) => db.prepare('SELECT COUNT(*) AS n FROM admin_sessions WHERE expires_at <= ?')
      .get(Date.now()).n === 0));

  // ---------- Secure trong production + logout hủy ở server ----------
  await stopServer(srv.child);
  srv = await startServer({ NODE_ENV: 'production' });
  const prodLogin = await login(srv.base);
  const prodToken = (prodLogin.setCookie.match(/admin_token=([0-9a-f]{64})/) || [])[1] || '';
  const prodCookie = 'admin_token=' + prodToken;
  check('production: cookie login có Secure + HttpOnly + SameSite=Lax + Max-Age 30 ngày',
    prodLogin.status === 200 && /;\s*Secure/i.test(prodLogin.setCookie)
    && /HttpOnly/i.test(prodLogin.setCookie) && /SameSite=Lax/i.test(prodLogin.setCookie)
    && prodLogin.setCookie.includes('Max-Age=2592000'), prodLogin.setCookie);
  check('production: stats với cookie → 200', (await stats(srv.base, prodCookie)).status === 200);

  const out = await req(srv.base, '/api/admin/logout', {
    method: 'POST', headers: { Cookie: prodCookie }
  });
  check('logout → 200 + xóa cookie (Max-Age=0 / hết hạn ngay)',
    out.status === 200 && /admin_token=;/.test(out.setCookie)
    && (/Max-Age=0/.test(out.setCookie) || /Expires=Thu, 01 Jan 1970/.test(out.setCookie)),
    out.setCookie);
  check('logout: phiên bị hủy ở server — dùng lại cookie cũ → 401',
    (await stats(srv.base, prodCookie)).status === 401 && sessionRow(prodToken) === null);
  const outAgain = await req(srv.base, '/api/admin/logout', { method: 'POST' });
  check('logout khi chưa đăng nhập vẫn 200 (idempotent)', outAgain.status === 200);
} finally {
  await stopServer(srv.child);
}

// ---------- Cảnh báo DATA_DIR trong thư mục code ----------
{
  const insideDir = path.join(ROOT, 'data', 'session-test-warning');
  try {
    const r = spawnSync(process.execPath, ['-e', "require('./src/db.js')"], {
      cwd: ROOT,
      env: { ...process.env, DATA_DIR: insideDir },
      encoding: 'utf8'
    });
    check('DATA_DIR trong thư mục code → cảnh báo rõ trong log (không chặn khởi động)',
      r.status === 0 && (r.stdout + r.stderr).includes('DATA_DIR đang nằm TRONG thư mục code'),
      { status: r.status, out: r.stdout + r.stderr });
  } finally {
    fs.rmSync(insideDir, { recursive: true, force: true });
    try { fs.rmdirSync(path.join(ROOT, 'data')); } catch (e) { /* data/ có sẵn thì giữ */ }
  }
}

// ---------- .gitignore chặn DB/secret ----------
{
  const gi = fs.readFileSync(path.join(ROOT, '.gitignore'), 'utf8');
  check('.gitignore: chặn data/, *.db (+wal/shm/journal), *.sqlite*, .env',
    ['data/', '*.db', '*.db-wal', '*.db-shm', '*.db-journal', '*.sqlite', '.env']
      .every((p) => gi.split('\n').map((l) => l.trim()).includes(p)), gi);
}

fs.rmSync(tmpDir, { recursive: true, force: true });
console.log(`\n${pass} PASS, ${fail} FAIL`);
process.exit(fail ? 1 : 0);
