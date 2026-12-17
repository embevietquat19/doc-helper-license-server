# License server v1.6.0 — 3 tool + License Hub (DigiMar / FBADS / DMOS / appos)

Server Express + SQLite duy nhất chạy tại `license.digimar.site`, phục vụ
cả 3 tool của anh. **v1.6.0 = v1.5.0 + License Hub** (verify entitlement
chung, admin CRUD entitlements, cấp hàng loạt + tab "Cấp hàng loạt" trên
`/admin`). Endpoint cũ của Doc Helper và Blueberry giữ nguyên hành vi
(test hồi quy 83/83 + 40/40 + hub 96).

## License Hub v1.6.0 — DigiMar / FBADS / DMOS / appos

Hub là source of truth cho entitlement (email có quyền dùng app nào, role
nào, tới khi nào, tối đa bao nhiêu thiết bị); mỗi app vẫn giữ tài khoản /
phiên / dữ liệu học tập của riêng nó. Một email có thể giữ nhiều
entitlement theo từng product; unique `(email, product)` chỉ tính license
đang hoạt động. `appos` là placeholder — tạo được entitlement nhưng chưa
có client verify, chưa đưa vào bulk UI mặc định.

### Cấu hình

```env
ADMIN_PASSWORD=<mật khẩu admin /admin>
LICENSE_CLIENT_SECRETS={"digimar":"<secret riêng>","fbads":"<secret riêng>"}
# hoặc dạng list: LICENSE_CLIENT_SECRETS=digimar:xxx,fbads:yyy
```

Mỗi client có secret riêng, chỉ dùng server-to-server (không nhúng vào
frontend, không commit). Chưa cấu hình secret nào thì
`/api/entitlements/*` trả `503 client_auth_not_configured` (fail-closed).

### `POST /api/entitlements/verify` — app server gọi lúc đăng nhập

Header: `Authorization: Bearer <client-secret>`.
Body: `{ "email": "hv01@example.com", "product": "digimar", "deviceId": "web-…" }`
(`product` chỉ `digimar | fbads | dmos | appos`; Doc Helper dùng
`/api/verify`, Flow dùng `/api/flow/verify`).
Trả về khi hợp lệ:

```json
{ "ok": true, "valid": true, "product": "digimar", "email": "hv01@example.com",
  "role": "student", "cohortId": "K2611", "cohortName": "K2611",
  "expiresAt": 1790000000000, "daysRemaining": 29,
  "unlimitedTime": false, "unlimitedDevices": false,
  "deviceCount": 1, "maxDevices": 2, "fbadsUsername": "hv01" }
```

Không hợp lệ: `{ "ok": true, "valid": false, "reason": "no_entitlement | revoked | expired | device_limit" }`.
Rate-limit: 30 lần / 10 phút / email+product, 600 lần / 10 phút / IP.

### `POST /api/entitlements/verify-many` — tối đa 10 product/request

Body: `{ "email": "...", "products": ["digimar", "fbads", "dmos"] }`.
Trả về: `{ "ok": true, "email": "...", "entitlements": { "digimar": {...}, ... } }`.
Rate-limit: 10 lần / 10 phút / client.

### Admin entitlements (cần đăng nhập, cookie `admin_token`)

- `GET /api/admin/entitlements?product=&email=&status=&limit=&offset=` — `status`: `active|expired|revoked`.
- `POST /api/admin/entitlements` `{ email*, product*, role?, cohortId?, cohortName?, days? (mặc định 30, 0 = không giới hạn), maxDevices? (mặc định 2, 0 = không giới hạn), note?, zalo?, fbadsUsername?, bundleId? }` — trùng entitlement đang hoạt động thì `409 entitlement_exists`; `fbads` + role `admin` thì `400 bad_role`.
- `PATCH /api/admin/entitlements/:id` — sửa role/cohort/hạn/thiết bị/ghi chú/Zalo/username FBADS; `{ revoked: true|false }` để khóa/mở.
- `POST /api/admin/entitlements/:id/revoke|restore`, `DELETE ...`, `GET .../:id/audit`.
- Mọi thao tác tạo/sửa/khóa/xóa ghi vào bảng `hub_audit` (không ghi mật khẩu/secret/key gốc).

### Bulk — cấp hàng loạt (tối đa 500 dòng/job)

- `POST /api/admin/bulk-licenses/dry-run` `{ rows: [...] }` hoặc `{ csv: "..." }` + `options: { days, maxDevices, cohort, updateExisting?, bundleId? }` — không ghi DB (chỉ lưu job preview), trả từng row `ok | skipped | error` kèm lý do. Rate-limit 20 lần / giờ.
- `POST /api/admin/bulk-licenses/commit` `{ jobId }` hoặc `{ rows | csv, options }` (+ header `Idempotency-Key` tùy chọn) — commit lại cùng jobId hoặc cùng input không tạo trùng; row lỗi không chặn row khác. Rate-limit 5 lần / giờ.
- `GET /api/admin/bulk-jobs`, `GET /api/admin/bulk-jobs/:id`, `GET /api/admin/bulk-jobs/:id/dmos-csv` (CSV tương thích DMOS: `name,email,role`, không password), `GET /api/admin/bulk-licenses/sample-csv`.
- CSV hub: `name,email,apps,digimar_role,fbads_role,dmos_role,fbads_username,cohort,expires_days,max_devices,note,zalo` (`apps` tách bằng `;`). FBADS trống username thì hub gợi ý `hv01`, `hv02`, …; role mặc định `student`. Cột `password` trong file DMOS cũ bị bỏ qua hoàn toàn — không lưu/log/trả về.
- Tab **🎓 License Hub** trên `/admin`: tạo/sửa/khóa/xóa entitlement, xem audit, cấp hàng loạt (paste CSV / upload file, chọn app + role theo app, dry-run preview, commit, lịch sử job, tải CSV DMOS / CSV lỗi).

### DB (migrate tự động, additive — không mất dữ liệu cũ)

Cột mới trên `licenses`: `role`, `cohort_id`, `cohort_name`, `fbads_username`, `source`, `job_id`, `bundle_id` + unique index `(email, product)` cho license đang hoạt động và unique `fbads_username`. Bảng mới: `hub_accounts` (email, name, zalo, note), `bulk_jobs`, `bulk_job_rows` (kèm `row_json` lưu row đã chuẩn hoá để commit giữ đúng preview), `hub_audit`. Không lưu mật khẩu plaintext ở bất kỳ bảng nào.

### Test

```bash
npm test   # = test-license-server (83) + test-flow-server (40) + test-hub (35 unit) + test-hub-server (61 integration)
node tests/test-hub.mjs
node tests/test-hub-server.mjs
```

## Tool nào dùng endpoint nào

| Tool | License? | Endpoint kiểm tra | Endpoint báo bản mới | Quản trị |
|---|---|---|---|---|
| **Doc Helper** (Tailieu.vn) | Có — key `TLV-…` hoặc email | `POST /api/verify` `{key\|email, deviceId}` | `GET /api/latest-extension` (file `latest.json`, v1.7.9) | Tab **Doc Helper** trên `/admin`: tạo key / kích hoạt email, sửa Zalo/ghi chú/hạn/thiết bị, khóa/mở/xóa |
| **Blueberry ADS Block** | Không | — (không có) | `GET /api/latest-blueberry` (file `latest-blueberry.json`, v2.4.0) + ZIP tại `/downloads/` | Tab **Blueberry ADS Block**: chỉ xem bản mới nhất + hướng dẫn phát hành bản mới |
| **Blueberry Flow** | Có — email + gói Free/Pro/VIP | `POST /api/flow/verify` `{key\|email, deviceId}` | `GET /api/latest-flow` (file `latest-flow.json`, v0.2.1) + ZIP tại `/downloads/` | Tab **Blueberry Flow** trên `/admin`: tạo/sửa/khóa/mở/xóa license Flow, xem quota tháng |

## Blueberry Flow — API chi tiết

### Gói (đã chốt)
- **Free:** 30 lượt/tháng · **Pro:** 300 lượt/tháng · **VIP:** không giới hạn (`monthlyQuota: null`).
- 1 lượt = 1 đơn vị quota. **Video = 5 đơn vị.** Quota reset vào đầu tháng
  (theo `monthKey` YYYY-MM, giờ UTC); sang tháng mới `usedThisMonth` về 0.

### `POST /api/flow/verify` — extension gọi trước khi chạy
Body: `{ "email": "khach@gmail.com", "deviceId": "bf-..." }` (hoặc `key`
thay email). Trả về:
```json
{ "ok": true, "valid": true, "plan": "pro", "expiresAt": 1780000000000,
  "daysRemaining": 29, "monthlyQuota": 300, "usedThisMonth": 12,
  "remaining": 288, "monthKey": "2026-11" }
```
`valid:false` với `reason`: `invalid` | `revoked` | `expired` |
`quota_exceeded`. VIP trả `monthlyQuota: null, remaining: null`.

### `POST /api/flow/consume` — extension gọi SAU MỖI TASK HOÀN THÀNH
Body: `{ "email": "...", "deviceId": "...", "units": 1, "kind": "text" }`
(`units` 1–5; video gửi `units: 5, kind: "video"`). Trả về số lượt còn
lại sau khi trừ + ghi 1 dòng vào bảng `flow_usage`. Hết quota / hết hạn /
bị khóa → `{ valid:false, reason }`, không trừ.
Rate-limit riêng: 300 lần / 10 phút / chứng chỉ (đủ cho 1 batch Pro chạy
dồn), 600 / 10 phút / IP. Verify dùng chung giới hạn cũ (30 / 10 phút).

### Admin Flow (cần đăng nhập, cookie `admin_token`)
- `GET /api/flow/stats` — tổng quan: số license theo gói, lượt đã dùng 30 ngày qua.
- `GET /api/admin/flow/licenses` (+ `?plan=free|pro|vip`) — chỉ license Flow.
- `POST /api/admin/flow/licenses` `{ email*, plan, days, monthlyQuota?, note, zalo }`
  — email đã có license Flow thì `409 email_exists` (cùng email vẫn có thể
  có license Doc Helper riêng — 409 chỉ tính trong cùng product).
- `PATCH /api/admin/flow/licenses/:id` `{ plan, monthlyQuota, usedThisMonth,
  note, zalo, expiresAtISO, days, unlimitedTime }` — đổi gói/quota, hoàn
  lượt cho khách bằng cách đặt lại `usedThisMonth`.
- `POST /api/admin/flow/licenses/:id/revoke|restore`, `DELETE ...`
- `GET /api/admin/flow/usage?licenseId=&limit=` — log trừ quota.

### Tách product — nguyên tắc
- Mọi license có cột `product`: `doc-helper` | `blueberry` | `blueberry-flow`.
  License cũ (trước 1.4.0) mặc định `doc-helper`.
- `/api/verify` chỉ tìm `product='doc-helper'`; `/api/flow/*` chỉ tìm
  `product='blueberry-flow'`. Cùng 1 email có thể có license ở cả 2 tool —
  đó là 2 bản riêng, không lẫn nhau (đã có test).
- `GET /api/admin/licenses?product=...` và `GET /api/admin/stats?product=...`
  lọc theo tool; không truyền thì trả tất cả (trang admin cũ vẫn thấy đủ).

## DB (SQLite, `licenses.db` — migrate tự động, không mất dữ liệu cũ)

Cột mới trên bảng `licenses`: `product`, `plan`, `monthly_quota` (NULL =
không giới hạn), `used_this_month`, `month_key`. Bảng mới `flow_usage`
(`license_id, device_id, units, kind, created_at`) — log từng lần trừ.
DB cũ tự thêm cột khi server khởi động (`ALTER TABLE ... ADD COLUMN`,
đã có thì bỏ qua) nên deploy 1.4.0 lên DB đang chạy không cần migrate tay.

Phiên admin bền vững: bảng `admin_sessions` (`token_hash` = SHA-256 của
token cookie, `created_at`, `last_seen_at`, `expires_at`) — migration
additive/idempotent (`CREATE TABLE IF NOT EXISTS`), trước khi tạo bảng
lần đầu trên DB đã có dữ liệu server tự sao lưu bằng `VACUUM INTO` vào
`DATA_DIR/backups/licenses-before-admin-sessions-*.db` (an toàn cả khi
DB ở chế độ WAL). Cookie `admin_token` httpOnly + SameSite=Lax + Secure
khi HTTPS/production, hạn 30 ngày trượt (gia hạn + refresh cookie khi
còn sử dụng, ghi DB tối đa 1 lần/giờ/phiên); logout xóa phiên ở server;
phiên hết hạn bị dọn lúc khởi động/lúc tạo phiên mới. Restart/redeploy
không đăng xuất admin — chỉ cần đăng nhập lại một lần đầu sau khi
deploy bản này (phiên RAM cũ không chuyển sang được).

`DATA_DIR` trên production phải là đường dẫn tuyệt đối **ngoài** thư mục
repo/app; nếu nằm trong thư mục code server cảnh báo trong log (không
chặn khởi động). `.gitignore` chặn `data/`, `backups/`, `*.db*`,
`*.sqlite*`, `.env*` (trừ `.env.example`).

## Test

```bash
npm test   # test-license-server (83) + test-flow-server (40) + test-hub (35 unit) + test-hub-server (61 integration) + test-admin-session (30)
node tests/test-license-server.mjs # bộ test gốc Doc Helper
node tests/test-flow-server.mjs   # 40 test Flow (verify/consume/quota/hết hạn/revoke/tách product/admin)
node tests/test-hub.mjs           # 35 unit License Hub (keys/CSV/validate/DB migration/bulk job/audit)
node tests/test-hub-server.mjs    # 61 integration License Hub (verify/auth/rate-limit/CRUD/bulk 500 rows/DMOS CSV/hồi quy)
node tests/test-admin-session.mjs # 30 phiên admin bền vững (login/logout/restart/hết hạn/gia hạn/backup migration/DATA_DIR)
```

## Deploy

Xem `DEPLOY.md` trong thư mục này. Tóm tắt: copy các file trong `server/`
(trừ `node_modules/` và `data/`) sang repo `doc-helper-license-server`,
commit, Hostinger tự deploy lại (Web App Node.js 24). **Không tự deploy
trong lần này.**
