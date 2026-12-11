// License Hub (server 1.6.0) — src/hub.js
// Hàm thuần cho bulk/entitlements: parse CSV, validate từng row, gợi ý
// username FBADS, xuất CSV tương thích DMOS. Không chạm DB, không lưu
// mật khẩu — cột password (nếu file DMOS cũ có) bị bỏ qua hoàn toàn.
'use strict';
const crypto = require('node:crypto');
const { normalizeEmail, isValidEmail, isValidHubAppProduct, isValidRoleForProduct, isValidFbadsUsername } = require('./keys');

const BULK_MAX_ROWS = 500;
const HUB_BULK_PRODUCTS = ['digimar', 'fbads', 'dmos']; // appos: placeholder, chưa vào bulk

function hashInput(text) {
  return crypto.createHash('sha256').update(String(text || ''), 'utf8').digest('hex');
}

// Parse CSV đơn giản (hỗ trợ field có dấu ngoặc kép, xuống dòng trong quote).
function parseCsv(text) {
  const rows = [];
  let row = [];
  let field = '';
  let inQuotes = false;
  const src = String(text || '').replace(/^\uFEFF/, '');
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (inQuotes) {
      if (c === '"') {
        if (src[i + 1] === '"') { field += '"'; i++; }
        else inQuotes = false;
      } else field += c;
    } else if (c === '"') {
      if (field === '') inQuotes = true;
      else field += c;
    } else if (c === ',') {
      row.push(field); field = '';
    } else if (c === '\n' || c === '\r') {
      if (c === '\r' && src[i + 1] === '\n') i++;
      row.push(field); field = '';
      if (row.some((v) => v !== '')) rows.push(row);
      row = [];
    } else field += c;
  }
  if (field !== '' || row.length) {
    row.push(field);
    if (row.some((v) => v !== '')) rows.push(row);
  }
  return rows;
}

// Chuyển CSV text -> danh sách row chuẩn {name,email,apps,roles,fbadsUsername,
// cohort,expiresDays,maxDevices,note,zalo,passwordIgnored}. Header không
// phân biệt hoa/thường; cột thừa bị bỏ qua. Trả {rows, errors, passwordIgnored}.
function parseBulkCsv(text) {
  const grid = parseCsv(text);
  const out = { rows: [], errors: [], passwordIgnored: false };
  if (!grid.length) { out.errors.push({ code: 'empty_csv', message: 'File CSV rỗng.' }); return out; }
  const header = grid[0].map((h) => String(h || '').trim().toLowerCase());
  const idx = (name) => header.indexOf(name);
  const hasPasswordCol = idx('password') >= 0;
  if (hasPasswordCol) out.passwordIgnored = true;
  for (let i = 1; i < grid.length; i++) {
    const g = grid[i];
    const get = (name) => {
      const j = idx(name);
      return j >= 0 ? String(g[j] || '').trim() : '';
    };
    const appsRaw = get('apps');
    const apps = appsRaw ? appsRaw.split(/[;,]/).map((a) => a.trim().toLowerCase()).filter(Boolean) : [];
    const roles = {};
    for (const p of ['digimar', 'fbads', 'dmos', 'appos']) {
      const r = get(p + '_role') || get('role');
      if (r) roles[p] = r.toLowerCase();
    }
    const expiresRaw = get('expires_days');
    const maxRaw = get('max_devices');
    out.rows.push({
      rowNo: i + 1,
      name: get('name'),
      email: get('email'),
      apps,
      roles,
      fbadsUsername: get('fbads_username'),
      cohort: get('cohort'),
      cohortId: get('cohort_id') || get('cohort'),
      expiresDays: expiresRaw === '' ? undefined : Number(expiresRaw),
      maxDevices: maxRaw === '' ? undefined : Number(maxRaw),
      note: get('note'),
      zalo: get('zalo'),
    });
  }
  return out;
}

// Gợi ý username FBADS dạng hv01, hv02, ... tránh trùng với tập đã có
// (username trong DB + username đã gợi ý trong job) và username trong file.
function suggestFbadsUsername(taken) {
  let n = 1;
  for (const u of taken) {
    const m = /^hv(\d+)$/i.exec(String(u || '').trim());
    if (m) n = Math.max(n, Number(m[1]) + 1);
  }
  let candidate = 'hv' + String(n).padStart(2, '0');
  while (taken.has(candidate.toLowerCase())) {
    n++;
    candidate = 'hv' + String(n).padStart(2, '0');
  }
  return candidate;
}

// Validate 1 row bulk. ctx: { existingActive: Map key email|product -> lic,
// takenUsernames: Set lowercase, fileSeen: Set key email|product }.
// Trả {status:'ok'|'skipped'|'error', errorCode, errorMessage, row} — row đã
// chuẩn hoá (role mặc định student, username gợi ý nếu thiếu, expiresDays/
// maxDevices mặc định). Không sửa ctx ngoài việc ghi fileSeen/takenUsernames.
function validateBulkRow(input, ctx) {
  const row = {
    name: String(input.name || '').trim().slice(0, 200),
    email: normalizeEmail(input.email || ''),
    apps: Array.isArray(input.apps) ? [...new Set(input.apps.map((a) => String(a).trim().toLowerCase()).filter(Boolean))] : [],
    roles: {},
    fbadsUsername: String(input.fbadsUsername || '').trim(),
    cohort: String(input.cohort || input.cohortId || '').trim().slice(0, 120),
    cohortId: String(input.cohortId || input.cohort || '').trim().slice(0, 120),
    expiresDays: input.expiresDays,
    maxDevices: input.maxDevices,
    note: String(input.note || '').trim().slice(0, 200),
    zalo: String(input.zalo || '').trim().slice(0, 20),
  };
  const err = (code, message) => ({ status: 'error', errorCode: code, errorMessage: message, row });
  if (!row.name) return err('bad_name', 'Thiếu tên (name).');
  if (!isValidEmail(row.email)) return err('bad_email', 'Email không đúng định dạng.');
  if (!row.apps.length) return err('bad_apps', 'Thiếu apps (digimar;fbads;dmos).');
  for (const p of row.apps) {
    if (p === 'appos') return err('appos_not_integrated', 'appos chưa có client — chỉ là placeholder, chưa cấp qua bulk.');
    if (!isValidHubAppProduct(p)) return err('bad_product', `Product không hợp lệ: ${p}.`);
  }
  for (const p of row.apps) {
    const r = String((input.roles && input.roles[p]) || 'student').toLowerCase();
    if (!isValidRoleForProduct(r, p)) {
      return err('bad_role', p === 'fbads' && r === 'admin'
        ? 'FBADS chỉ có teacher là cao nhất — không gán role admin cho fbads.'
        : `Role không hợp lệ cho ${p}: ${r}.`);
    }
    row.roles[p] = r;
  }
  if (row.expiresDays !== undefined) {
    if (!Number.isFinite(row.expiresDays) || row.expiresDays < 0 || row.expiresDays > 3650) {
      return err('bad_expires_days', 'expires_days phải từ 0 (không giới hạn) tới 3650.');
    }
    row.expiresDays = Math.floor(row.expiresDays);
  }
  if (row.maxDevices !== undefined) {
    if (!Number.isFinite(row.maxDevices) || row.maxDevices < 0 || row.maxDevices > 20) {
      return err('bad_max_devices', 'max_devices phải từ 0 (không giới hạn) tới 20.');
    }
    row.maxDevices = Math.floor(row.maxDevices);
  }
  if (row.zalo && !/^\+?\d{9,15}$/.test(row.zalo.replace(/[\s.]/g, ''))) {
    return err('bad_zalo', 'Số Zalo không đúng (9–15 chữ số).');
  }
  // Trùng trong file (cùng email + product) hoặc đã có license đang hoạt động.
  for (const p of row.apps) {
    const key = row.email + '|' + p;
    if (ctx.fileSeen && ctx.fileSeen.has(key)) return err('duplicate_in_file', `Trùng email + product ${p} trong file.`);
  }
  let allExist = true;
  for (const p of row.apps) {
    const key = row.email + '|' + p;
    if (!(ctx.existingActive && ctx.existingActive.has(key))) { allExist = false; break; }
  }
  if (allExist) return { status: 'skipped', errorCode: 'already_exists', errorMessage: 'Đã có entitlement đang hoạt động cho tất cả app đã chọn.', row };
  if (row.apps.includes('fbads')) {
    if (row.fbadsUsername) {
      if (!isValidFbadsUsername(row.fbadsUsername)) {
        return err('bad_fbads_username', 'fbads_username sai định dạng (3–32 ký tự, chữ/số, ., _, -).');
      }
      const low = row.fbadsUsername.toLowerCase();
      if ((ctx.takenUsernames && ctx.takenUsernames.has(low)) ||
          (ctx.existingUsernames && ctx.existingUsernames.has(low))) {
        return err('fbads_username_taken', `fbads_username đã dùng: ${row.fbadsUsername}.`);
      }
    } else {
      const taken = new Set([...(ctx.takenUsernames || []), ...(ctx.existingUsernames || [])]);
      row.fbadsUsername = suggestFbadsUsername(taken);
      row.fbadsUsernameSuggested = true;
    }
  }
  for (const p of row.apps) {
    if (ctx.fileSeen) ctx.fileSeen.add(row.email + '|' + p);
  }
  if (row.fbadsUsername && ctx.takenUsernames) ctx.takenUsernames.add(row.fbadsUsername.toLowerCase());
  return { status: 'ok', errorCode: '', errorMessage: '', row };
}

// CSV tương thích DMOS (GĐ1): chỉ name,email,role — KHÔNG có password.
function dmosCsv(rows) {
  const esc = (v) => {
    const s = String(v == null ? '' : v);
    return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
  };
  const lines = ['name,email,role'];
  for (const r of rows) lines.push([esc(r.name), esc(r.email), esc(r.role || 'student')].join(','));
  return lines.join('\n') + '\n';
}

// CSV mẫu của hub (theo kế hoạch §5.6).
function sampleBulkCsv() {
  return 'name,email,apps,digimar_role,fbads_role,dmos_role,fbads_username,cohort,expires_days,max_devices,note,zalo\n'
    + 'Nguyen Van A,hv01@example.com,digimar;fbads,student,student,,hv01,K2611,30,2,Lop K2611,\n'
    + 'Tran Thi B,hv02@example.com,digimar;dmos,student,,student,,K2611,30,2,,\n';
}

module.exports = {
  BULK_MAX_ROWS, HUB_BULK_PRODUCTS, hashInput, parseCsv, parseBulkCsv,
  suggestFbadsUsername, validateBulkRow, dmosCsv, sampleBulkCsv,
};
