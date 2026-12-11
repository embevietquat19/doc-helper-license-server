// License Hub — tests/test-hub-server.mjs (server v1.6.0)
// Kiểm chứng qua HTTP thật: entitlements verify / verify-many (auth client
// secret, rate-limit), admin entitlements CRUD + audit + CSRF, bulk
// dry-run/commit (idempotency, 500 rows, DMOS CSV), hồi quy /api/verify
// và /api/flow/*. Dùng DATA_DIR tạm — không chạm DB thật.
// Chạy: node tests/test-hub-server.mjs
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'hub-test-'));
process.env.DATA_DIR = tmpDir;
process.env.ADMIN_PASSWORD = 'Test-Admin-123';
process.env.LICENSE_CLIENT_SECRETS = JSON.stringify({ digimar: 'secret-digimar', fbads: 'secret-fbads' });
process.env.ENT_VERIFY_RATE_LIMIT_MAX = '5';
process.env.ENT_VERIFY_RATE_LIMIT_WINDOW_MS = '60000';

let pass = 0, fail = 0;
function check(name, ok, extra) {
  if (ok) { pass++; console.log('PASS', name); }
  else { fail++; console.log('FAIL', name, extra ? JSON.stringify(extra).slice(0, 600) : ''); }
}

const app = (await import('../server.js')).default;
const srv = await new Promise((resolve) => { const s = app.listen(0, () => resolve(s)); });
const port = srv.address().port;
const base = `http://127.0.0.1:${port}`;
const j = async (p, opts = {}) => {
  const { headers: h = {}, ...rest } = opts;
  const r = await fetch(base + p, { headers: { 'Content-Type': 'application/json', ...h }, ...rest });
  const text = await r.text();
  let data = {};
  try { data = JSON.parse(text); } catch { data = { _raw: text }; }
  return { status: r.status, data, text, setCookie: r.headers.get('set-cookie') || '' };
};
const login = await j('/api/admin/login', { method: 'POST', body: JSON.stringify({ password: 'Test-Admin-123' }) });
check('admin login 200 + cookie', login.status === 200 && /admin_token=/.test(login.setCookie));
const cookie = login.setCookie.split(';')[0];
const auth = { headers: { Cookie: cookie } };
const digimarAuth = { headers: { Authorization: 'Bearer secret-digimar' } };
const fbadsAuth = { headers: { Authorization: 'Bearer secret-fbads' } };
const entVerify = (email, product, deviceId, authz) => j('/api/entitlements/verify',
  { ...(authz || digimarAuth), method: 'POST', body: JSON.stringify({ email, product, deviceId: deviceId || 'dev-1' }) });
const createEnt = (body) => j('/api/admin/entitlements', { ...auth, method: 'POST', body: JSON.stringify(body) });

// ---------- health ----------
const health = await j('/');
check('health: version 1.6.0', health.status === 200 && health.data.version === '1.6.0', health.data);

// ---------- entitlements verify: auth ----------
const noAuth = await j('/api/entitlements/verify', { method: 'POST', body: JSON.stringify({ email: 'a@x.vn', product: 'digimar' }) });
check('ent verify không Bearer: 401 unauthorized_client', noAuth.status === 401 && noAuth.data.error === 'unauthorized_client', noAuth.data);
const badSecret = await j('/api/entitlements/verify', { headers: { Authorization: 'Bearer sai-secret' }, method: 'POST', body: JSON.stringify({ email: 'a@x.vn', product: 'digimar' }) });
check('ent verify secret sai: 401', badSecret.status === 401);
const badProduct = await entVerify('a@x.vn', 'doc-helper');
check('ent verify product doc-helper: 400 bad_product (dùng /api/verify cũ)', badProduct.status === 400 && badProduct.data.error === 'bad_product', badProduct.data);
const badEmail = await entVerify('khong-phai-email', 'digimar');
check('ent verify email sai: 400 bad_email', badEmail.status === 400 && badEmail.data.error === 'bad_email');

// ---------- tạo entitlement + verify ----------
const e1 = await createEnt({ email: 'hv01@example.com', name: 'HV 01', product: 'digimar', role: 'student', cohortId: 'K2611', days: 30, maxDevices: 2, note: 'test' });
check('tạo entitlement digimar: 200, role student, cohort K2611', e1.status === 200 && e1.data.ok && e1.data.license?.role === 'student' && e1.data.license?.cohortId === 'K2611' && e1.data.license?.product === 'digimar', e1.data);
const eDup = await createEnt({ email: 'hv01@example.com', product: 'digimar' });
check('tạo trùng entitlement đang hoạt động: 409 entitlement_exists', eDup.status === 409 && eDup.data.error === 'entitlement_exists');
const eFbadsAdmin = await createEnt({ email: 'gv01@example.com', product: 'fbads', role: 'admin' });
check('tạo fbads role admin: 400 bad_role', eFbadsAdmin.status === 400 && eFbadsAdmin.data.error === 'bad_role');
const eFbads = await createEnt({ email: 'hv01@example.com', product: 'fbads', role: 'student', fbadsUsername: 'hv01', days: 30 });
check('tạo entitlement fbads cùng email: ok, username hv01', eFbads.status === 200 && eFbads.data.license?.fbadsUsername === 'hv01', eFbads.data);
const eFbadsDupUser = await createEnt({ email: 'khac@example.com', product: 'fbads', fbadsUsername: 'hv01' });
check('tạo fbads trùng username: 409 fbads_username_taken', eFbadsDupUser.status === 409 && eFbadsDupUser.data.error === 'fbads_username_taken');
const eDmos = await createEnt({ email: 'gv01@example.com', product: 'dmos', role: 'teacher', days: 0, maxDevices: 0 });
check('tạo entitlement dmos teacher không giới hạn', eDmos.status === 200 && eDmos.data.license?.role === 'teacher' && eDmos.data.license?.maxDevices === 0, eDmos.data);

const v1 = await entVerify('hv01@example.com', 'digimar');
check('ent verify digimar hợp lệ: valid, role, cohort, daysRemaining>0',
  v1.status === 200 && v1.data.valid && v1.data.role === 'student' && v1.data.cohortId === 'K2611' && v1.data.daysRemaining > 0 && v1.data.maxDevices === 2, v1.data);
const vFbads = await entVerify('hv01@example.com', 'fbads', 'dev-1', fbadsAuth);
check('ent verify fbads: valid + fbadsUsername hv01', vFbads.data.valid && vFbads.data.fbadsUsername === 'hv01', vFbads.data);
const vWrong = await entVerify('hv01@example.com', 'dmos');
check('ent verify sai product (có digimar nhưng hỏi dmos): no_entitlement', vWrong.data.valid === false && vWrong.data.reason === 'no_entitlement', vWrong.data);
const vNone = await entVerify('khong-co@example.com', 'digimar');
check('ent verify email lạ: no_entitlement', vNone.data.valid === false && vNone.data.reason === 'no_entitlement');
const vMany = await j('/api/entitlements/verify-many', { ...digimarAuth, method: 'POST', body: JSON.stringify({ email: 'hv01@example.com', products: ['digimar', 'fbads', 'dmos', 'appos'] }) });
check('verify-many: digimar+fbads valid, dmos/appos no_entitlement',
  vMany.status === 200 && vMany.data.entitlements.digimar?.valid && vMany.data.entitlements.fbads?.valid
  && vMany.data.entitlements.dmos?.valid === false && vMany.data.entitlements.appos?.reason === 'no_entitlement', vMany.data);
const vManyBad = await j('/api/entitlements/verify-many', { ...digimarAuth, method: 'POST', body: JSON.stringify({ email: 'hv01@example.com', products: Array(11).fill('digimar') }) });
check('verify-many 11 product: 400 bad_products', vManyBad.status === 400 && vManyBad.data.error === 'bad_products');

// ---------- device limit / hết hạn / revoke ----------
const eDev = await createEnt({ email: 'dev01@example.com', product: 'digimar', days: 30, maxDevices: 1 });
check('tạo entitlement maxDevices=1', eDev.status === 200, eDev.data);
const vDev1 = await entVerify('dev01@example.com', 'digimar', 'dev-a');
const vDev2 = await entVerify('dev01@example.com', 'digimar', 'dev-b');
check('device limit: dev-a ok, dev-b device_limit', vDev1.data.valid && vDev2.data.valid === false && vDev2.data.reason === 'device_limit', vDev2.data);
const vDev1Again = await entVerify('dev01@example.com', 'digimar', 'dev-a');
check('device đã đăng ký verify lại vẫn ok', vDev1Again.data.valid === true, vDev1Again.data);
const yesterday = new Date(Date.now() - 24 * 60 * 60 * 1000);
const ymd = yesterday.getFullYear() + '-' + String(yesterday.getMonth() + 1).padStart(2, '0') + '-' + String(yesterday.getDate()).padStart(2, '0');
const patchExp = await j(`/api/admin/entitlements/${eDev.data.license.id}`, { ...auth, method: 'PATCH', body: JSON.stringify({ expiresAtISO: ymd }) });
check('PATCH entitlement đổi hạn về hôm qua', patchExp.status === 200 && patchExp.data.ok, patchExp.data);
const vExp = await entVerify('dev01@example.com', 'digimar', 'dev-a');
check('verify hết hạn: expired', vExp.data.valid === false && vExp.data.reason === 'expired', vExp.data);
const rev = await j(`/api/admin/entitlements/${e1.data.license.id}/revoke`, { ...auth, method: 'POST' });
check('revoke entitlement digimar', rev.status === 200 && rev.data.ok);
const vRev = await entVerify('hv01@example.com', 'digimar');
check('verify sau revoke: revoked', vRev.data.valid === false && vRev.data.reason === 'revoked', vRev.data);
const res2 = await j(`/api/admin/entitlements/${e1.data.license.id}/restore`, { ...auth, method: 'POST' });
const vRes = await entVerify('hv01@example.com', 'digimar');
check('restore: verify valid trở lại', res2.status === 200 && vRes.data.valid === true, vRes.data);

// ---------- admin entitlements: list / patch role / audit / auth / CSRF ----------
const listDig = await j('/api/admin/entitlements?product=digimar', auth);
check('admin entitlements list digimar: chỉ digimar', listDig.status === 200 && listDig.data.ok && listDig.data.entitlements.length >= 2 && listDig.data.entitlements.every((l) => l.product === 'digimar'), { n: listDig.data.entitlements?.length });
const listEmail = await j('/api/admin/entitlements?email=HV01', auth);
check('admin entitlements tìm theo email (không phân biệt hoa/thường)', listEmail.data.entitlements.some((l) => l.email === 'hv01@example.com'));
const patchRole = await j(`/api/admin/entitlements/${e1.data.license.id}`, { ...auth, method: 'PATCH', body: JSON.stringify({ role: 'teacher', cohortId: 'K2612' }) });
check('PATCH entitlement role teacher + cohort K2612', patchRole.status === 200 && patchRole.data.license?.role === 'teacher' && patchRole.data.license?.cohortId === 'K2612', patchRole.data);
const audit = await j(`/api/admin/entitlements/${e1.data.license.id}/audit`, auth);
check('audit entitlement: có create/update/revoke/restore',
  audit.status === 200 && ['entitlement.create', 'entitlement.update', 'entitlement.revoke', 'entitlement.restore'].every((a) => audit.data.audit.some((x) => x.action === a)), audit.data);
const noAuthAdmin = await j('/api/admin/entitlements');
check('admin entitlements chưa đăng nhập: 401', noAuthAdmin.status === 401);
const csrf = await j('/api/admin/entitlements', { ...auth, headers: { Cookie: cookie, Origin: 'https://evil.example.com' }, method: 'POST', body: JSON.stringify({ email: 'csrf@x.vn', product: 'digimar' }) });
check('admin POST với Origin lạ: 403 forbidden_origin', csrf.status === 403 && csrf.data.error === 'forbidden_origin', csrf.data);

// ---------- hồi quy endpoint cũ ----------
const docOld = await j('/api/admin/licenses', { ...auth, method: 'POST', body: JSON.stringify({ email: 'doc-old@example.com', days: 30, maxDevices: 2, note: 'doc helper' }) });
check('tạo Doc Helper cũ', docOld.status === 200 && docOld.data.ok, docOld.data);
const vDocAtDoc = await j('/api/verify', { method: 'POST', body: JSON.stringify({ email: 'doc-old@example.com', deviceId: 'dev-1' }) });
check('HỒI QUY: Doc Helper verify được ở /api/verify', vDocAtDoc.data.valid === true, vDocAtDoc.data);
const vDigAtDoc = await j('/api/verify', { method: 'POST', body: JSON.stringify({ email: 'hv01@example.com', deviceId: 'dev-1' }) });
check('HỒI QUY: license digimar KHÔNG verify được ở /api/verify', vDigAtDoc.data.valid === false && vDigAtDoc.data.reason === 'invalid', vDigAtDoc.data);
const flowOld = await j('/api/admin/flow/licenses', { ...auth, method: 'POST', body: JSON.stringify({ email: 'flow-old@example.com', plan: 'free', days: 30 }) });
const vFlow = await j('/api/flow/verify', { method: 'POST', body: JSON.stringify({ email: 'flow-old@example.com', deviceId: 'dev-1' }) });
check('HỒI QUY: Flow verify được ở /api/flow/verify', flowOld.status === 200 && vFlow.data.valid === true, vFlow.data);
const vFlowAtEnt = await entVerify('flow-old@example.com', 'digimar');
check('HỒI QUY: license Flow không lẫn sang entitlements digimar', vFlowAtEnt.data.valid === false && vFlowAtEnt.data.reason === 'no_entitlement');

// ---------- bulk dry-run (CSV) ----------
const csv = [
  'name,email,apps,digimar_role,fbads_role,dmos_role,fbads_username,cohort,expires_days,max_devices,note,zalo',
  'Bulk Mot,bulk01@example.com,digimar;fbads,student,student,,,K2611,30,2,,',
  'Bulk Hai,bulk02@example.com,digimar;dmos,student,,teacher,,K2611,30,2,,',
  'Bulk Loi,not-an-email,digimar,student,,,,,30,2,,',
  'Bulk Trung,bulk01@example.com,digimar,student,,,,,30,2,,',
  'Bulk Appos,bulk03@example.com,appos,student,,,,,30,2,,',
  'Bulk Admin Fbads,bulk04@example.com,fbads,,admin,,,30,2,,',
  'Da Co,hv01@example.com,digimar,student,,,,,30,2,,',
  'Co Pass,bulk05@example.com,digimar;fbads,student,student,,hv77,K2611,30,2,,',
].join('\n');
const dry = await j('/api/admin/bulk-licenses/dry-run', { ...auth, method: 'POST', body: JSON.stringify({ csv }) });
check('bulk dry-run: total 8, ok 3, error 4, skipped 1',
  dry.status === 200 && dry.data.ok && dry.data.totalRows === 8 && dry.data.okRows === 3 && dry.data.errorRows === 4 && dry.data.skippedRows === 1, dry.data);
const dryRows = dry.data.rows || [];
const bulk01Ok = dryRows.find((r) => r.email === 'bulk01@example.com' && r.status === 'ok');
const byEmail = Object.fromEntries(dryRows.map((r) => [r.email, r]));
check('dry-run row bulk01: ok, fbads username gợi ý hv02 (hv01 đã có)',
  bulk01Ok && bulk01Ok.fbadsUsername === 'hv02' && bulk01Ok.fbadsUsernameSuggested === true, bulk01Ok);
check('dry-run row lỗi email: bad_email', byEmail['not-an-email']?.errorCode === 'bad_email');
check('dry-run row trùng file: duplicate_in_file', byEmail['bulk01@example.com'] && dryRows.filter((r) => r.email === 'bulk01@example.com')[1]?.errorCode === 'duplicate_in_file');
check('dry-run row appos: appos_not_integrated', dryRows.find((r) => r.email === 'bulk03@example.com')?.errorCode === 'appos_not_integrated');
check('dry-run row fbads admin: bad_role', dryRows.find((r) => r.email === 'bulk04@example.com')?.errorCode === 'bad_role');
check('dry-run row đã có: skipped', byEmail['hv01@example.com']?.status === 'skipped');
const dryNoAuth = await j('/api/admin/bulk-licenses/dry-run', { method: 'POST', body: JSON.stringify({ csv }) });
check('bulk dry-run chưa đăng nhập: 401', dryNoAuth.status === 401);

// ---------- bulk commit theo jobId + idempotency ----------
const jobId = dry.data.jobId;
const commit1 = await j('/api/admin/bulk-licenses/commit', { ...auth, method: 'POST', body: JSON.stringify({ jobId }) });
check('bulk commit job: created 6 (bulk01 x2 + bulk02 x2 + bulk05 x2), skipped 1, failed 4',
  commit1.status === 200 && commit1.data.ok && commit1.data.status === 'committed' && commit1.data.created === 6 && commit1.data.skipped === 1 && commit1.data.failed === 4, commit1.data);
const vBulk01Dig = await entVerify('bulk01@example.com', 'digimar');
const vBulk01Fb = await entVerify('bulk01@example.com', 'fbads');
const vBulk02Dmos = await entVerify('bulk02@example.com', 'dmos');
check('sau commit: bulk01 digimar+fbads valid, bulk02 dmos teacher valid',
  vBulk01Dig.data.valid && vBulk01Fb.data.valid && vBulk01Fb.data.fbadsUsername === 'hv02'
  && vBulk02Dmos.data.valid && vBulk02Dmos.data.role === 'teacher', { vBulk01Fb: vBulk01Fb.data, vBulk02Dmos: vBulk02Dmos.data });
const commitAgain = await j('/api/admin/bulk-licenses/commit', { ...auth, method: 'POST', body: JSON.stringify({ jobId }) });
check('commit lại cùng jobId: deduped, created giữ 6, không tạo trùng',
  commitAgain.status === 200 && commitAgain.data.deduped === true && commitAgain.data.created === 6, commitAgain.data);
const jobGet = await j(`/api/admin/bulk-jobs/${jobId}`, auth);
check('GET bulk job: committed + rows đủ 8', jobGet.status === 200 && jobGet.data.job?.status === 'committed' && jobGet.data.job?.rows?.length === 8, jobGet.data.job);
const jobsList = await j('/api/admin/bulk-jobs', auth);
check('GET bulk jobs history: có job vừa commit', jobsList.status === 200 && jobsList.data.jobs.some((x) => x.id === jobId));

// ---------- DMOS CSV export (không password) ----------
const dmosCsvRes = await j(`/api/admin/bulk-jobs/${jobId}/dmos-csv`, auth);
check('DMOS CSV export: có bulk02 teacher, không chứa password/123456',
  dmosCsvRes.status === 200 && dmosCsvRes.text.includes('name,email,role') && dmosCsvRes.text.includes('Bulk Hai,bulk02@example.com,teacher')
  && !dmosCsvRes.text.includes('password') && !dmosCsvRes.text.includes('123456'), dmosCsvRes.text);
const sampleCsv = await j('/api/admin/bulk-licenses/sample-csv', auth);
check('CSV mẫu bulk: có header name,email,apps', sampleCsv.status === 200 && sampleCsv.text.includes('name,email,apps'), sampleCsv.text);

// ---------- bulk commit trực tiếp + Idempotency-Key ----------
const directRows = [{ name: 'Direct Mot', email: 'direct01@example.com', apps: ['digimar'], roles: { digimar: 'student' } }];
const direct1 = await j('/api/admin/bulk-licenses/commit', { ...auth, headers: { Cookie: cookie, 'Idempotency-Key': 'key-abc-123' }, method: 'POST', body: JSON.stringify({ rows: directRows, options: { days: 30 } }) });
check('bulk commit trực tiếp rows: created 1', direct1.status === 200 && direct1.data.created === 1 && direct1.data.jobId, direct1.data);
const direct2 = await j('/api/admin/bulk-licenses/commit', { ...auth, headers: { Cookie: cookie, 'Idempotency-Key': 'key-abc-123' }, method: 'POST', body: JSON.stringify({ rows: directRows, options: { days: 30 } }) });
check('bulk commit trực tiếp lặp lại cùng Idempotency-Key: deduped, cùng jobId',
  direct2.status === 200 && direct2.data.deduped === true && direct2.data.jobId === direct1.data.jobId, direct2.data);

// ---------- bulk > 500 rows ----------
const bigRows = Array.from({ length: 501 }, (_, i) => ({ name: 'Big ' + i, email: `big${i}@example.com`, apps: ['digimar'], roles: {} }));
const tooBig = await j('/api/admin/bulk-licenses/dry-run', { ...auth, method: 'POST', body: JSON.stringify({ rows: bigRows }) });
check('bulk dry-run 501 rows: 400 too_many_rows', tooBig.status === 400 && tooBig.data.error === 'too_many_rows', tooBig.data);

// ---------- bulk 500 rows ----------
const rows500 = Array.from({ length: 500 }, (_, i) => ({ name: 'Row ' + i, email: `row${i}@example.com`, apps: ['digimar'], roles: {} }));
const dry500 = await j('/api/admin/bulk-licenses/dry-run', { ...auth, method: 'POST', body: JSON.stringify({ rows: rows500 }) });
check('bulk dry-run 500 rows: ok 500', dry500.status === 200 && dry500.data.okRows === 500, { okRows: dry500.data.okRows });
const commit500 = await j('/api/admin/bulk-licenses/commit', { ...auth, method: 'POST', body: JSON.stringify({ jobId: dry500.data.jobId }) });
check('bulk commit 500 rows: created 500, failed 0', commit500.status === 200 && commit500.data.created === 500 && commit500.data.failed === 0, commit500.data);
const vRow499 = await entVerify('row499@example.com', 'digimar');
check('verify 1 trong 500 row đã commit: valid', vRow499.data.valid === true, vRow499.data);

// ---------- rate-limit verify-many (client fbads, chưa dùng) ----------
let rateLimited = false;
for (let i = 0; i < 11; i++) {
  const r = await j('/api/entitlements/verify-many', { ...fbadsAuth, method: 'POST', body: JSON.stringify({ email: 'hv01@example.com', products: ['digimar'] }) });
  if (r.status === 429) rateLimited = true;
}
check('verify-many quá 10 lần/10 phút: 429 rate_limited', rateLimited);

// ---------- rate-limit ent verify (5 lần / email+product) ----------
let entLimited = false;
for (let i = 0; i < 6; i++) {
  const r = await entVerify('ratelimit@example.com', 'digimar');
  if (r.status === 429) entLimited = true;
}
check('ent verify quá 5 lần / email+product: 429', entLimited);

// ---------- CSV có cột password: bị bỏ qua, không lộ trong response ----------
const csvPass = 'name,email,apps,password\nCo Pass,pass01@example.com,digimar,MatKhauBiMat123\n';
const dryPass = await j('/api/admin/bulk-licenses/dry-run', { ...auth, method: 'POST', body: JSON.stringify({ csv: csvPass }) });
check('CSV có password: passwordIgnored=true, response không chứa password',
  dryPass.status === 200 && dryPass.data.passwordIgnored === true && !JSON.stringify(dryPass.data).includes('MatKhauBiMat123'), dryPass.data);

await new Promise((resolve) => srv.close(resolve));
fs.rmSync(tmpDir, { recursive: true, force: true });
console.log(`\n${pass} PASS, ${fail} FAIL`);
process.exit(fail ? 1 : 0);
