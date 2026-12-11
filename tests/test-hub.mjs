// License Hub — tests/test-hub.mjs (server v1.6.0)
// Unit test (không HTTP): keys helpers, hub CSV/validate, DB migration +
// hub_accounts / bulk_jobs / hub_audit. Dùng DATA_DIR tạm — không chạm
// DB thật. Chạy: node tests/test-hub.mjs
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hub-unit-'));
process.env.DATA_DIR = tmpDir;

let pass = 0, fail = 0;
function check(name, ok, extra) {
  if (ok) { pass++; console.log('PASS', name); }
  else { fail++; console.log('FAIL', name, extra ? JSON.stringify(extra) : ''); }
}

const keys = await import('../src/keys.js');
const hub = await import('../src/hub.js');
const db = (await import('../src/db.js')).default;

// ---------- keys: products / roles / username / client secrets ----------
check('HUB_PRODUCTS có digimar/fbads/dmos/appos + cũ',
  ['doc-helper', 'blueberry', 'blueberry-flow', 'digimar', 'fbads', 'dmos', 'appos'].every((p) => keys.HUB_PRODUCTS.includes(p)));
check('isValidHubAppProduct: digimar ok, doc-helper không',
  keys.isValidHubAppProduct('digimar') && !keys.isValidHubAppProduct('doc-helper'));
check('role fbads+admin bị chặn, fbads+teacher ok, digimar+admin ok',
  !keys.isValidRoleForProduct('admin', 'fbads') && keys.isValidRoleForProduct('teacher', 'fbads') && keys.isValidRoleForProduct('admin', 'digimar'));
check('fbads username: hv01 ok, "a" ngắn quá, "hv 01" có khoảng trắng',
  keys.isValidFbadsUsername('hv01') && !keys.isValidFbadsUsername('a') && !keys.isValidFbadsUsername('hv 01'));
const secretsJson = keys.parseClientSecrets('{"digimar":"s1","fbads":"s2"}');
check('parseClientSecrets JSON', secretsJson.digimar === 's1' && secretsJson.fbads === 's2');
const secretsList = keys.parseClientSecrets('digimar:s1, fbads:s2');
check('parseClientSecrets dạng list', secretsList.digimar === 's1' && secretsList.fbads === 's2');
check('parseClientSecrets rỗng -> {}', Object.keys(keys.parseClientSecrets('')).length === 0);

// ---------- hub: parse CSV ----------
const sample = hub.sampleBulkCsv();
const parsed = hub.parseBulkCsv(sample);
check('parse sample CSV: 2 rows, apps tách ";"',
  parsed.rows.length === 2 && parsed.rows[0].apps.join(',') === 'digimar,fbads' && parsed.rows[0].fbadsUsername === 'hv01' && parsed.rows[0].expiresDays === 30, parsed.rows);
const quoted = hub.parseBulkCsv('name,email,apps\n"Nguyen, Van A",a@x.vn,digimar\n');
check('parse CSV có dấu phẩy trong quote', quoted.rows.length === 1 && quoted.rows[0].name === 'Nguyen, Van A', quoted.rows);
const legacy = hub.parseBulkCsv('name,email,role,password\nA,a@x.vn,student,123456\n');
check('CSV DMOS cũ có cột password: bị đánh dấu bỏ qua, row vẫn parse',
  legacy.passwordIgnored === true && legacy.rows.length === 1 && legacy.rows[0].email === 'a@x.vn');
check('parse CSV rỗng: báo empty_csv', hub.parseBulkCsv('').errors[0]?.code === 'empty_csv');

// ---------- hub: validate row ----------
function freshCtx() {
  return { existingActive: new Set(), existingUsernames: new Set(), fileSeen: new Set(), takenUsernames: new Set() };
}
const v1 = hub.validateBulkRow({ name: 'A', email: 'A@X.vn', apps: ['digimar', 'fbads'], roles: {} }, freshCtx());
check('validate ok: email chuẩn hoá thường, role mặc định student, gợi ý hv01',
  v1.status === 'ok' && v1.row.email === 'a@x.vn' && v1.row.roles.digimar === 'student' && v1.row.fbadsUsername === 'hv01' && v1.row.fbadsUsernameSuggested === true, v1);
const ctx2 = freshCtx();
hub.validateBulkRow({ name: 'A', email: 'a@x.vn', apps: ['digimar'], roles: {} }, ctx2);
const vDup = hub.validateBulkRow({ name: 'B', email: 'a@x.vn', apps: ['digimar'], roles: {} }, ctx2);
check('validate trùng trong file: duplicate_in_file', vDup.status === 'error' && vDup.errorCode === 'duplicate_in_file', vDup);
check('validate email sai: bad_email',
  hub.validateBulkRow({ name: 'A', email: 'khong-phai-email', apps: ['digimar'], roles: {} }, freshCtx()).errorCode === 'bad_email');
check('validate thiếu tên: bad_name',
  hub.validateBulkRow({ name: '', email: 'a@x.vn', apps: ['digimar'], roles: {} }, freshCtx()).errorCode === 'bad_name');
check('validate fbads admin: bad_role',
  hub.validateBulkRow({ name: 'A', email: 'a@x.vn', apps: ['fbads'], roles: { fbads: 'admin' } }, freshCtx()).errorCode === 'bad_role');
check('validate appos trong bulk: appos_not_integrated',
  hub.validateBulkRow({ name: 'A', email: 'a@x.vn', apps: ['appos'], roles: {} }, freshCtx()).errorCode === 'appos_not_integrated');
check('validate username FBADS trùng DB: fbads_username_taken',
  hub.validateBulkRow({ name: 'A', email: 'a@x.vn', apps: ['fbads'], roles: {}, fbadsUsername: 'hv01' },
    { ...freshCtx(), existingUsernames: new Set(['hv01']) }).errorCode === 'fbads_username_taken');
check('validate username FBADS sai định dạng: bad_fbads_username',
  hub.validateBulkRow({ name: 'A', email: 'a@x.vn', apps: ['fbads'], roles: {}, fbadsUsername: 'hv 01' }, freshCtx()).errorCode === 'bad_fbads_username');
check('validate đã có entitlement: skipped/already_exists',
  hub.validateBulkRow({ name: 'A', email: 'a@x.vn', apps: ['digimar'], roles: {} },
    { ...freshCtx(), existingActive: new Set(['a@x.vn|digimar']) }).status === 'skipped');
check('validate expires_days quá lớn: bad_expires_days',
  hub.validateBulkRow({ name: 'A', email: 'a@x.vn', apps: ['digimar'], roles: {}, expiresDays: 99999 }, freshCtx()).errorCode === 'bad_expires_days');
check('suggestFbadsUsername: hv01, hv02 đã có -> hv03',
  hub.suggestFbadsUsername(new Set(['hv01', 'hv02'])) === 'hv03');

// ---------- hub: DMOS CSV ----------
const csv = hub.dmosCsv([{ name: 'Nguyen, A', email: 'a@x.vn', role: 'teacher' }, { name: 'B', email: 'b@x.vn', role: 'student' }]);
check('dmosCsv: header name,email,role; không có password; quote tên có phẩy',
  csv.startsWith('name,email,role\n') && !csv.includes('password') && csv.includes('"Nguyen, A",a@x.vn,teacher') && csv.includes('b@x.vn,student'), csv);

// ---------- db: migration + hub tables ----------
const lic = db.createLicense({
  keyHash: 'a'.repeat(64), prefix: 'EMAIL', note: 'unit', expiresAt: Date.now() + 86400000,
  maxDevices: 2, email: 'hub-unit@x.vn', product: 'digimar', role: 'teacher',
  cohortId: 'K2611', cohortName: 'K2611', fbadsUsername: '', source: 'bulk', jobId: 7, bundleId: 'b1',
});
check('createLicense hub: role/cohort/source/jobId/bundleId lưu đủ',
  lic.role === 'teacher' && lic.cohortId === 'K2611' && lic.source === 'bulk' && lic.jobId === 7 && lic.bundleId === 'b1', lic);
let uniqueEnforced = false;
try {
  db.createLicense({
    keyHash: 'b'.repeat(64), prefix: 'EMAIL', note: '', expiresAt: Date.now() + 86400000,
    maxDevices: 2, email: 'hub-unit@x.vn', product: 'digimar',
  });
} catch (e) { uniqueEnforced = String(e.message).includes('UNIQUE constraint'); }
check('unique (email, product) active: tạo trùng bị chặn', uniqueEnforced);
const lic2 = db.createLicense({
  keyHash: 'c'.repeat(64), prefix: 'EMAIL', note: '', expiresAt: Date.now() + 86400000,
  maxDevices: 2, email: 'hub-unit@x.vn', product: 'fbads', fbadsUsername: 'hv01',
});
check('cùng email product khác được; findActiveLicenseByEmail + findLicenseByFbadsUsername',
  db.findActiveLicenseByEmail('hub-unit@x.vn', 'fbads')?.id === lic2.id
  && db.findLicenseByFbadsUsername('hv01')?.id === lic2.id
  && db.findActiveLicenseByEmail('hub-unit@x.vn', 'dmos') === null);
db.revokeLicense(lic.id, true);
check('revoked thì findActive trả null, findLicenseByEmail vẫn thấy revoked',
  db.findActiveLicenseByEmail('hub-unit@x.vn', 'digimar') === null && db.findLicenseByEmail('hub-unit@x.vn', 'digimar')?.revoked === true);
const upd = db.updateLicense(lic2.id, { role: 'teacher', cohortId: 'K2612', fbadsUsername: 'hv99' });
check('updateLicense hub fields', upd.role === 'teacher' && upd.cohortId === 'K2612' && upd.fbadsUsername === 'hv99', upd);

const acc = db.upsertHubAccount('hub-unit@x.vn', { name: 'Unit', zalo: '0901234567', note: 'n1' });
check('upsertHubAccount tạo mới', acc.email === 'hub-unit@x.vn' && acc.name === 'Unit');
const acc2 = db.upsertHubAccount('hub-unit@x.vn', { name: 'Unit 2' });
check('upsertHubAccount cập nhật tên, giữ zalo', acc2.name === 'Unit 2' && acc2.zalo === '0901234567');

const job = db.createBulkJob({
  createdBy: 'admin', totalRows: 2, okRows: 1, errorRows: 1, skippedRows: 0,
  inputHash: 'abc', options: { days: 30 },
  rows: [
    { rowNo: 2, email: 'a@x.vn', name: 'A', products: ['digimar'], roles: { digimar: 'student' }, status: 'pending', errorCode: '', errorMessage: '', createdLicenseIds: [] },
    { rowNo: 3, email: 'bad', name: 'B', products: ['digimar'], roles: {}, status: 'error', errorCode: 'bad_email', errorMessage: 'Email sai', createdLicenseIds: [] },
  ],
});
check('createBulkJob + getBulkJob: đủ rows, counts đúng',
  job.id > 0 && job.status === 'dry_run' && job.rows.length === 2 && job.rows[1].errorCode === 'bad_email', job);
db.updateBulkJobRow(job.rows[0].id, { status: 'created', createdLicenseIds: [123] });
const job2 = db.getBulkJob(job.id);
check('updateBulkJobRow lưu created ids', job2.rows[0].status === 'created' && job2.rows[0].createdLicenseIds[0] === 123, job2.rows[0]);
db.updateBulkJob(job.id, { status: 'committed', resultSummary: { created: 1 } });
check('updateBulkJob committed + summary', db.getBulkJob(job.id).status === 'committed' && db.getBulkJob(job.id).resultSummary.created === 1);
check('listBulkJobs thấy job', db.listBulkJobs(10).some((j) => j.id === job.id));

const auditId = db.audit({ actor: 'admin', action: 'entitlement.create', email: 'a@x.vn', product: 'digimar', licenseId: 123, detail: { role: 'student' }, ip: '127.0.0.1' });
const audits = db.listAudit({ licenseId: 123 });
check('audit ghi + đọc theo license', auditId > 0 && audits.length === 1 && audits[0].action === 'entitlement.create' && audits[0].detail.role === 'student', audits);

fs.rmSync(tmpDir, { recursive: true, force: true });
console.log(`\n${pass} PASS, ${fail} FAIL`);
process.exit(fail ? 1 : 0);
