# Security Requirements — CISM

Diturunkan dari `01_AUDIT_REPORT.md` dan `03_THREAT_MODEL.md`. Format ID: `SR-<domain>-<nn>`. Prioritas: P0 (wajib sebelum dipakai di luar lab), P1 (wajib sebelum produksi), P2 (hardening).

## 1. Authentication & Session (`SR-AUTH`)

| ID | Requirement | Kriteria penerimaan | Prioritas | Trace |
|---|---|---|---|---|
| SR-AUTH-01 | Semua kredensial diverifikasi terhadap hash password. Tidak boleh ada jalur login yang mengabaikan password. | Request login tanpa/salah password → 401/422; test otomatis untuk `/api/login` dan `/api/sessions`. | P0 | F-06 |
| SR-AUTH-02 | Login gagal memberi respons dan waktu yang seragam untuk user tidak ada, salah password, dan nonaktif. | Gunakan dummy bcrypt hash; ukur timing test; respons identik. | P1 | F-16 |
| SR-AUTH-03 | Akun nonaktif tidak dapat login dan seluruh token/sesi aktifnya langsung tidak berlaku. | Update `active=false` → token lama 401 pada request berikutnya; middleware cek `active` di semua route `auth:sanctum`. | P1 | F-12 |
| SR-AUTH-04 | Token akses memiliki masa berlaku terbatas dan dapat dicabut. | Set `sanctum.expiration` (≤24 jam) atau refresh token; logout revoke token; endpoint "revoke all sessions". | P1 | F-12 |
| SR-AUTH-05 | Ganti password / reset password mencabut semua sesi dan tidak menyimpan password di localStorage. | Endpoint change-password dengan verifikasi password lama; revoke tokens; token disimpan di HttpOnly cookie atau memory. | P2 | F-12 |
| SR-AUTH-06 | Password policy minimum 10 karakter, tidak sama dengan password demo, dan wajib ganti default sebelum penggunaan non-lab. | Validasi server-side; test create user password pendek ditolak. | P2 | F-13 |
| SR-AUTH-07 | Rate limit login per IP dan per akun, dengan backoff/lockout progresif. | 429 setelah ambang; test sprayer lintas IP terdeteksi; audit login_failed. | P1 | F-16 |
| SR-AUTH-08 | Tidak ada kredensial default yang di-hardcode di frontend bundle. | Hapus nilai awal email/password di `App.vue`; scan bundle untuk password demo. | P1 | F-13 |

## 2. Authorization & Access Control (`SR-ACC`)

| ID | Requirement | Kriteria penerimaan | Prioritas | Trace |
|---|---|---|---|---|
| SR-ACC-01 | Setiap endpoint API wajib memiliki keputusan authorization eksplisit (role + kepemilikan resource) di server. | Matriks authorization per role lulus 100% test (lihat test plan); endpoint baru tanpa policy ditolak review. | P0 | F-03, F-05, F-09, F-10 |
| SR-ACC-02 | Endpoint Training Lab hanya aktif pada mode lab/training dan tidak di-mount di deployment normal. | `APP_ENV=production` → `/api/sessions`, `/api/reports/inventory/preview`, `/api/suppliers/notes`, `/api/requests/*`, `/api/users/access`, `/api/materials/update-stock`, `/api/inventory/reservations`, `/api/audit-logs/events`, `/api/documents/check`, `/api/admin/fixtures/reset` balas 404. | P0 | F-19, F-03 |
| SR-ACC-03 | Requester hanya dapat membaca/mengubah request miliknya sendiri. | Requester A mengakses request Requester B → 404/403; list terfilter. | P0 | F-04 |
| SR-ACC-04 | Hanya admin yang dapat mengubah role/status user, approve/reject request, dan mengelola supplier/material; hanya warehouse yang dapat mutasi stok/issue/SDS. | Uji negatif tiap role terhadap tiap endpoint → 403; test matrix. | P0 | F-03, F-05, F-09, F-10 |
| SR-ACC-05 | Perubahan role/active user dicegah untuk self-demotion, menonaktifkan diri, dan admin terakhir. | Test admin terakhir → 409/422; self-disable ditolak. | P1 | F-20 |
| SR-ACC-06 | Approval hanya dari status `pending`, dengan reservasi stok atomik dan aktor admin; issue hanya dari `approved`, stok dan reserved cukup. | Test approve ganda → 409; approve saat stok kurang → 422; paralel approve tidak oversell. | P1 | F-07, F-09 |
| SR-ACC-07 | Penolakan akses tidak membocorkan keberadaan resource (gunakan 404 untuk IDOR). | Respons 404 konsisten; tidak ada beda body untuk id ada/tidak. | P2 | F-04 |

## 3. Input, Data & Injection (`SR-DATA`)

| ID | Requirement | Kriteria penerimaan | Prioritas | Trace |
|---|---|---|---|---|
| SR-DATA-01 | Semua query DB memakai parameter binding / query builder; dilarang interpolasi input ke SQL mentah. | Tidak ada string SQL dengan variabel; SAST bersih; payload SQLi (`' OR 1=1--`, `UNION SELECT`, `;DROP`) tidak mengubah hasil/error. | P0 | F-01 |
| SR-DATA-02 | Respons API hanya memuat field yang diizinkan (allowlist), tidak pernah `password`, `remember_token`, `email_verified_at` (kecuali perlu). | Test schema respons `/api/users`, `/api/users/{id}`, `/api/profile` tidak memuat field terlarang. | P0 | F-02 |
| SR-DATA-03 | Nilai numerik stok/quantity divalidasi positif dan invariant `stock >= reserved >= 0` dijaga di semua mutasi. | Test update stock invalid → 422; invariant dicek setelah setiap operasi. | P1 | F-07, F-10 |
| SR-DATA-04 | Transaksi stok memakai locking/atomic update untuk mencegah race oversell. | Test 50 request reservasi paralel: `reserved <= stock`, tidak ada stok negatif; `decide/issue/movement` tetap lock. | P1 | F-07 |
| SR-DATA-05 | Input string dibatasi panjangnya; wildcard LIKE di-escape; output CSV disanitasi dari formula injection. | Test input > max → 422; sel awal `=cmd` diberi prefix `'` atau sanitized di CSV. | P2 | F-17, F-20 |
| SR-DATA-06 | Validasi mass-assignment dan whitelist tabel/kolom dipertahankan; field sensitif tidak bisa di-set lewat input tak sah. | Test kirim `role=admin` pada update profil sendiri → diabaikan/ditolak. | P1 | F-20 |

## 4. File Upload & Dokumen (`SR-FILE`)

| ID | Requirement | Kriteria penerimaan | Prioritas | Trace |
|---|---|---|---|---|
| SR-FILE-01 | Upload hanya menerima tipe yang diizinkan (SDS: PDF) dengan verifikasi MIME/magic bytes dan ekstensi; tolak lainnya. | File `.php`, `.html`, `.svg`, `.exe`, PDF palsu → 422; PDF valid diterima. | P1 | F-08 |
| SR-FILE-02 | Nama file disanitasi/di-generate ulang; file disimpan di luar webroot; download memakai `Content-Disposition: attachment` dan `nosniff`. | Cek response header download; path tidak dapat diakses lewat URL langsung; tidak ada path traversal. | P1 | F-08 |
| SR-FILE-03 | Batas ukuran, kuota per user, dan retensi/pembersihan file diterapkan; scan malware bila memungkinkan. | Upload melebihi batas → 413/422; kuota tercapai ditolak; reset/cleanup bekerja. | P2 | F-08 |
| SR-FILE-04 | Akses upload/download/delete hanya untuk role yang berwenang (warehouse) dan terhubung ke material yang ada. | Requester/admin upload → 403; IDOR dokumen → 404. | P1 | F-03, F-08 |

## 5. Logging, Audit & Monitoring (`SR-LOG`)

| ID | Requirement | Kriteria penerimaan | Prioritas | Trace |
|---|---|---|---|---|
| SR-LOG-01 | Semua event keamanan (login sukses/gagal, logout, CRUD, keputusan request, mutasi stok, upload/download/delete SDS, perubahan role, akses ditolak) dicatat ke penyimpanan persisten. | Insert baris audit untuk setiap aksi; test akses `/api/audit-logs/events` menghasilkan record baru. | P1 | F-11 |
| SR-LOG-02 | Audit log append-only; reset fixture tidak menghapus jejak audit; field details tidak memuat password/token/secret. | Test reset tidak menghapus audit; scan log untuk secret. | P1 | F-11, F-20 |
| SR-LOG-03 | Log mencatat user_id, role, IP (dengan konfigurasi trusted proxy), timestamp, outcome, dan resource id; kegagalan otorisasi dicatat. | Sampel audit valid; spoof X-Forwarded-For tidak mengubah IP bila proxy tidak terpercaya. | P2 | F-11, F-20 |

## 6. Secrets, Konfigurasi & Infrastruktur (`SR-INF`)

| ID | Requirement | Kriteria penerimaan | Prioritas | Trace |
|---|---|---|---|---|
| SR-INF-01 | Tidak ada secret/kredensial hardcoded di source, image, compose, atau bundle frontend; gunakan env/secret manager dan `APP_KEY` unik per deployment. | `gitleaks`/scan bersih; compose memakai `${VAR}`; rotasi kunci demo. | P1 | F-13 |
| SR-INF-02 | Port publik hanya di localhost untuk lab; jika perlu remote wajib TLS + HSTS + firewall. | `docker compose config` menunjukkan `127.0.0.1:...`; akses dari host lain ditolak; HTTPS aktif bila remote. | P1 | F-14 |
| SR-INF-03 | Security headers terpasang di reverse proxy untuk frontend dan API (`CSP`, `X-Content-Type-Options`, `X-Frame-Options`/`frame-ancestors`, `Referrer-Policy`, `Permissions-Policy`, HSTS bila TLS). | `curl -I` memuat header; CSP `default-src 'self'`, tanpa inline script yang tidak perlu; font di-host lokal atau diizinkan eksplisit. | P2 | F-15 |
| SR-INF-04 | Container di-hardening: non-root, `cap_drop: ALL`, `read_only` + tmpfs untuk write, resource limit, image dipin/di-scan. | `docker inspect` menunjukkan non-root/limit; Trivy tidak ada Critical/High yang belum diterima. | P2 | F-18 |
| SR-INF-05 | DB tidak terekspos publik dan akun DB beda per fungsi dengan least privilege; kredensial lab tidak dipakai di luar lab. | Port DB tidak dipublish; role `cism_lab` hanya DB training; test koneksi eksternal gagal. | P1 | F-13, F-14 |
| SR-INF-06 | Mode debug off, error generik, log tidak membocorkan stack trace/secret; dependency bebas CVE kritis. | `APP_DEBUG=false`; `composer audit`/`npm audit` bersih atau terdokumentasi; error 500 tanpa stack. | P2 | F-20 |

## 7. Kepatuhan & Proses (`SR-GOV`)

| ID | Requirement | Kriteria penerimaan | Prioritas | Trace |
|---|---|---|---|---|
| SR-GOV-01 | Threat model di-review setiap perubahan arsitektur/endpoint baru. | Dokumen `03_THREAT_MODEL.md` ter-update; checklist PR. | P2 | — |
| SR-GOV-02 | Security test plan dieksekusi di CI sebelum rilis; temuan P0/P1 harus tertutup. | Pipeline menjalankan unit/feature/SAST/dependency scan; gate fail on P0/P1. | P1 | `04_SECURITY_TEST_PLAN.md` |
| SR-GOV-03 | Aplikasi hanya dinyatakan siap jika seluruh test authorization matrix, injection, upload, concurrency, dan session lulus serta tidak ada temuan Critical/High terbuka. | Exit criteria test plan terpenuhi; laporan hasil ditandatangani. | P1 | — |

## 8. Traceability ringkas

| Temuan | Requirement terkait |
|---|---|
| F-01 SQLi | SR-DATA-01 |
| F-02 hash leak | SR-DATA-02 |
| F-03 training authz | SR-ACC-01, SR-ACC-02, SR-ACC-04, SR-FILE-04 |
| F-04 IDOR | SR-ACC-03, SR-ACC-07 |
| F-05 privilege | SR-ACC-01, SR-ACC-04 |
| F-06 auth bypass | SR-AUTH-01 |
| F-07 race | SR-ACC-06, SR-DATA-03, SR-DATA-04 |
| F-08 upload | SR-FILE-01..04 |
| F-09 workflow | SR-ACC-06 |
| F-10 stock tamper | SR-ACC-04, SR-DATA-03 |
| F-11 audit | SR-LOG-01..03 |
| F-12 token | SR-AUTH-03..05 |
| F-13 secrets | SR-AUTH-06, SR-INF-01, SR-INF-05 |
| F-14 network | SR-INF-02 |
| F-15 headers | SR-INF-03 |
| F-16 rate limit | SR-AUTH-02, SR-AUTH-07 |
| F-17 CSV | SR-DATA-05 |
| F-18 container | SR-INF-04 |
| F-19 lab exposed | SR-ACC-02 |
| F-20 misc | SR-ACC-05, SR-DATA-05, SR-DATA-06, SR-INF-06, SR-LOG-03 |
