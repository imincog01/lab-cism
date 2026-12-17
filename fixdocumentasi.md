# Dokumentasi Perbaikan Keamanan CISM

Referensi temuan: `securityanalis.md` (F-01 s.d. F-20).
Tanggal: 2026-12-17.

Ringkasan perubahan kode/konfigurasi utama:
- `backend/app/Http/Controllers/CismController.php`
- `backend/app/Http/Controllers/TrainingController.php`
- `backend/app/Http/Middleware/EnsureUserIsActive.php` (baru)
- `backend/app/Providers/AppServiceProvider.php`
- `backend/bootstrap/app.php`
- `backend/config/app.php`, `backend/config/sanctum.php`, `backend/config/cors.php` (baru)
- `backend/routes/api.php`
- `backend/docker/apache.conf`, `backend/docker/postgres-init.sh` (baru; menggantikan `postgres-init.sql`)
- `frontend/src/App.vue`, `frontend/nginx.conf`
- `docker-compose.yml`, `README.md`, `.env.example`, `.gitignore`

| ID | Temuan | Status |
|---|---|---|
| F-01 | SQL Injection training report | Fixed |
| F-02 | Kebocoran password hash/remember_token | Fixed |
| F-03 | Broken access control Training Lab | Fixed |
| F-04 | IDOR detail request training | Fixed |
| F-05 | Privilege escalation `/api/users/access` | Fixed |
| F-06 | Auth bypass `/api/sessions` | Fixed |
| F-07 | Race condition reservasi | Fixed |
| F-08 | Upload file tanpa allowlist/kuota/scan | Fixed (sebagian) |
| F-09 | Workflow approval bypass | Fixed |
| F-10 | Manipulasi stok/material | Fixed |
| F-11 | Audit logging training tidak persisten | Fixed (sebagian) |
| F-12 | Token/session lifecycle lemah | Mitigated (sebagian) |
| F-13 | Secret/kredensial hardcoded | Mitigated (sebagian) |
| F-14 | Bind `0.0.0.0`, tanpa TLS | Fixed (TLS residual) |
| F-15 | Missing security headers/CSP | Fixed |
| F-16 | Rate limiting minim | Mitigated (sebagian) |
| F-17 | CSV/formula injection | Fixed |
| F-18 | Container belum hardening | Mitigated (sebagian) |
| F-19 | Endpoint training terekspos | Fixed |
| F-20 | Observasi lain | Mitigated (sebagian) |

Catatan eksekusi: lingkungan audit tidak memiliki PHP/Composer/Docker daemon aktif, sehingga lint, test, dan build belum dijalankan di sini. Langkah verifikasi di bawah wajib dijalankan pada host dengan Docker/PHP untuk konfirmasi runtime.

---

## F-01 — SQL Injection training report

- **Issue**: Parameter `search` pada `POST /api/reports/inventory/preview` diinterpolasi langsung ke string SQL (`LIKE '%{$search}%'`).
- **Root cause**: Penggunaan `select()` dengan raw SQL dan konkatenasi input user; tidak memakai parameter binding; tidak ada role check eksplisit.
- **Impact**: Exfiltrasi data DB `cism_training`, error-based leak, DoS query; dapat dipanggil semua user login.
- **Mitigation / Fix**:
  - `TrainingController::report()` memakai query builder dengan binding:
    `where('case_key','report')->where('name','ilike','%'.$escaped.'%')->get(['id','name','stock'])`.
  - Wildcard LIKE (`\`, `%`, `_`) di-escape dengan `addcslashes()`.
  - Validasi `search` tetap max 150; kolom dikembalikan allowlist (`id,name,stock`).
  - Role check `admin`/`warehouse` ditambahkan (lihat F-03).
- **Langkah verifikasi**:
  1. Login requester, panggil `POST /api/reports/inventory/preview` dengan `{"search":"' UNION SELECT id,name,stock FROM training_lab --"}` → harus `403` (role) atau hasil kosong/aman, tanpa error SQL.
  2. Login admin/warehouse (mode training aktif), kirim payload `'`, `%`, `_`, `\`, `'; DROP TABLE training_lab; --` → respons normal, tidak ada perubahan skema/data.
  3. `semgrep --config p/php` / grep raw SQL: tidak ada interpolasi variabel ke query.
- **Risiko tersisa**: Query LIKE tetap memindai tabel (`ilike '%...%'`) sehingga pada data besar berpotensi beban; dibatasi role dan throttle training.

---

## F-02 — Kebocoran `password` hash & `remember_token` di API users

- **Issue**: `GET /api/users` dan `PUT /api/users/{id}` mengembalikan seluruh kolom tabel `users`, termasuk hash password dan `remember_token`.
- **Root cause**: `DB::table('users')->paginate()` dan `->find($id)` tanpa allowlist kolom; model `User::$hidden` tidak berlaku untuk query builder.
- **Impact**: Hash bcrypt dan remember token terekspos ke respons/UI/log admin; risiko offline cracking dan session exposure.
- **Mitigation / Fix**:
  - Konstanta `USER_COLUMNS = ['id','name','email','role','active','created_at','updated_at']`.
  - `userQuery()` memilih kolom tersebut; dipakai di `index()` dan return `update()`.
  - `store()` user mengembalikan `$u->only(USER_COLUMNS)`.
  - `profile()` dan `login()` tetap memakai allowlist field.
- **Langkah verifikasi**:
  1. `curl -s "$BASE/users" -H "Authorization: Bearer $ADMIN" | jq '.data[0] | keys'` → tidak ada `password`, `remember_token`.
  2. `curl -s -X PUT "$BASE/users/<id>" -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' -d '{"name":"Test"}' | jq 'keys'` → field aman.
  3. Cek respons `/api/profile` dan `/api/login` tidak memuat hash/token internal selain token sesi yang memang dikembalikan saat login.
- **Risiko tersisa**: Hash password tetap ada di DB (wajib) dan akun demo memakai password bersama (`CismDemo!2026`) sampai dirotasi.

---

## F-03 — Broken access control pada endpoint Training Lab

- **Issue**: Semua endpoint training dapat dipanggil user terautentikasi mana pun; hanya `reset` yang mengecek admin.
- **Root cause**: `TrainingController::run()` hanya `auth()->check()`; route training di-mount di API yang sama tanpa role middleware.
- **Impact**: Requester/warehouse dapat mengubah role, approve workflow, mengubah stok, upload file, dan memicu reservasi.
- **Mitigation / Fix**:
  - Route training di-gate dengan `config('app.training_lab')` (`TRAINING_LAB_ENABLED`, default `false`) di `routes/api.php`; pada deployment normal semua route training → 404.
  - Defense-in-depth: helper `requireRole()` di `TrainingController` diterapkan per aksi:
    - report: `admin`, `warehouse`
    - supplier: `admin`
    - requestDetail: `admin`, `requester` (require owner; lihat F-04)
    - privilege: `admin`
    - upload: `warehouse`
    - workflow: `admin`
    - material: `admin`, `warehouse` (`name` hanya `admin`)
    - reserve: `admin`
    - logging: `admin`
    - reset: `admin`
  - Middleware `active` dan throttle `training` ditambahkan pada group terautentikasi.
- **Langkah verifikasi**:
  1. Dengan `TRAINING_LAB_ENABLED=false`, token role apa pun memanggil `/api/users/access`, `/api/reports/inventory/preview`, `/api/admin/fixtures/reset` → `404`.
  2. Aktifkan mode training (`TRAINING_LAB_ENABLED=true`) lalu ulangi tiap endpoint dengan requester/warehouse → `403`.
  3. Jalankan authorization matrix di `security/04_SECURITY_TEST_PLAN.md` (TC-TRN-01..05, TC-ACC-01..16).
- **Risiko tersisa**: Jika operator menyalakan `TRAINING_LAB_ENABLED=true` di lingkungan terbuka, fixture lab tetap menjadi permukaan tambahan; gunakan hanya di lingkungan pelatihan terisolasi.

---

## F-04 — IDOR detail request training

- **Issue**: `POST /api/requests/inspection` mengambil baris `training_lab` berdasarkan `id` tanpa memeriksa kepemilikan.
- **Root cause**: Query hanya `where('case_key','request')->where('id',$id)` tanpa filter `owner_id`/role.
- **Impact**: Requester dapat membaca request fixture milik user lain.
- **Mitigation / Fix**:
  - Role dibatasi `admin`/`requester`.
  - Untuk requester, query ditambah `where('owner_id', auth()->id())`.
  - Resource tidak ditemukan/ bukan milik → `404` (mencegah enumerasi).
  - Audit akses request dicatat.
- **Langkah verifikasi**:
  1. Login requester1, cari id request milik requester2 (fixture), panggil `/api/requests/inspection {"id": <id_milik_req2>}` → `404`.
  2. Requester memanggil id milik sendiri → `200`.
  3. Admin memanggil id mana pun → `200`; warehouse → `403`.
- **Risiko tersisa**: Data fixture training memang dapat dibaca admin; jika fixture berisi data sensitif, jangan aktifkan mode training.

---

## F-05 — Privilege escalation `/api/users/access`

- **Issue**: User terautentikasi apa pun dapat mengubah `role` fixture menjadi `admin`.
- **Root cause**: Tidak ada cek role aktor, validasi target, maupun audit.
- **Impact**: Eskalasi hak; pola berbahaya jika logika disalin ke tabel `users` utama.
- **Mitigation / Fix**:
  - `TrainingController::privilege()` memanggil `requireRole(['admin'])`.
  - Update dijalankan dalam transaksi + `lockForUpdate()`.
  - Audit before/after (`old_role`, `role`) dicatat ke `training_audits`.
  - App utama: `update`/`destroy` user mencegah admin menonaktifkan/demote dirinya dan mencegah menghapus/menonaktifkan admin aktif terakhir; token dicabut saat role berubah atau akun dinonaktifkan.
- **Langkah verifikasi**:
  1. Requester/warehouse memanggil `/api/users/access {"id":<fixture>,"role":"admin"}` → `403`, `role` tetap.
  2. Admin memanggil endpoint → `200`, audit `training_role_updated` bertambah.
  3. Admin mencoba `PUT /api/users/<self> {"role":"requester"}` → `422`; `DELETE /api/users/<self>` → `422`; menonaktifkan admin aktif terakhir → `422`.
- **Risiko tersisa**: Admin tetap dapat mengubah role user lain secara sah; kontrol dual-approval/audit alert admin belum ada.

---

## F-06 — Authentication bypass `/api/sessions`

- **Issue**: Password nullable dan tidak diverifikasi; cukup email `training@cism.local` untuk `authenticated=true`.
- **Root cause**: Implementasi membandingkan email saja; `password_hash` di fixture tidak pernah dicek; mengembalikan string `training-session-only` palsu.
- **Impact**: Autentikasi testing palsu; jika string dianggap token dapat disalahgunakan; tidak ada audit login training.
- **Mitigation / Fix**:
  - Validasi `password` menjadi `required|string|max:150`.
  - Verifikasi dengan `Hash::check($password, $row->password_hash)` terhadap fixture `case_key='authentication'`; email harus `training@cism.local`.
  - Respons hanya `{authenticated: bool}` (tanpa fake session token).
  - Audit `training_login_success`/`training_login_failed` dengan IP.
  - Route throttled `training-auth` (5/menit per email+IP, 20/menit per IP) dan hanya tersedia saat mode training aktif.
- **Langkah verifikasi**:
  1. `POST /api/sessions {"email":"training@cism.local"}` tanpa password → `422`.
  2. Password salah → `401`, `authenticated:false`, audit gagal bertambah.
  3. Password benar (`TrainingOnly!2026` dari seeder) → `200`, `authenticated:true`.
- **Risiko tersisa**: Password fixture default (`TrainingOnly!2026`) tertulis di seeder; hanya untuk lab lokal, wajib diganti/diabaikan di luar lab.

---

## F-07 — Race condition / TOCTOU reservasi stok training

- **Issue**: Cek `stock - reserved < quantity`, lalu `usleep(250000)`, lalu `increment('reserved')` tanpa lock/transaksi.
- **Root cause**: Operasi non-atomik check-then-act dengan jeda buatan; tidak ada row lock.
- **Impact**: Request paralel lolos cek bersamaan → `reserved > stock` (oversell).
- **Mitigation / Fix**:
  - `TrainingController::reserve()` dibungkus `DB::connection('training')->transaction(...)` dengan `lockForUpdate()` pada baris fixture.
  - Validasi stok dilakukan di dalam lock, lalu update `reserved` secara atomik.
  - `usleep` dihapus.
  - Audit reservasi dicatat.
  - Pola yang sama pada alur utama `CismController::decide/issue/movement` tetap memakai `lockForUpdate()`.
- **Langkah verifikasi**:
  1. Reset fixture (admin), pastikan `stock=10, reserved=0`.
  2. Jalankan 50 request paralel `POST /api/inventory/reservations {"quantity":1}` (admin, mode training).
  3. Jumlah sukses ≤ 10 dan di DB `reserved <= stock`, tidak ada nilai negatif.
  4. Test paralel approve/issue utama (TC-BIZ-06) untuk memastikan tidak oversell/double decrement.
- **Risiko tersisa**: Lock per baris meningkatkan contention pada stok populer; untuk volume tinggi pertimbangkan antrian/atomic conditional update.

---

## F-08 — Upload file tanpa allowlist tipe/kuota/scan

- **Issue**: `/api/documents/check` menerima file apa pun ≤10MB, tanpa kuota, nama asli dikembalikan, disimpan permanen.
- **Root cause**: Hanya validasi `file|max:10240`; tidak ada cek MIME/ekstensi/magic bytes/kuota; `TrainingController::upload` tidak membatasi role.
- **Impact**: Disk exhaustion, penyimpanan malware/HTML/SVG, potensi stored XSS jika kelak disajikan inline.
- **Mitigation / Fix**:
  - `TrainingController::upload()`:
    - Role `warehouse` saja.
    - Validasi `required|file|mimes:pdf|extensions:pdf|max:5120`.
    - Verifikasi MIME `application/pdf` + magic bytes `%PDF`.
    - Kuota direktori `training-lab` maksimal 50MB sebelum menyimpan.
    - Nama file disimpan dengan hash (`putFile`), nama tampilan disanitasi `[^A-Za-z0-9._-]`.
    - Audit `training_file_uploaded`.
  - `CismController::upload()` (SDS): tambah `extensions:pdf` + cek MIME/magic bytes `%PDF`; download menambah `X-Content-Type-Options: nosniff` (global header nginx juga aktif).
- **Langkah verifikasi**:
  1. Upload `.php`, `.html`, `.svg`, `.exe`, atau PDF palsu (rename) ke `/api/documents` dan `/api/documents/check` → `422`, file tidak tersimpan.
  2. Upload PDF valid → `2xx`, file di disk privat bukan di webroot.
  3. Upload > batas (5MB training / 10MB SDS) → `413/422`.
  4. Upload berulang hingga total direktori training >50MB → `422 quota exceeded`.
  5. Download SDS cek header `Content-Disposition: attachment` dan `X-Content-Type-Options: nosniff`.
- **Risiko tersisa**: Belum ada antivirus/malware scanning (ClamAV) dan kuota training bersifat global direktori, bukan per user; file PDF tetap dapat berisi konten berbahaya bila dibuka di viewer rentan.

---

## F-09 — Workflow approval bypass

- **Issue**: `/api/requests/approval` mengubah status menjadi `approved` tanpa cek role, status, maupun reservasi stok.
- **Root cause**: Update langsung tanpa transaksi, tanpa `requireRole`, tanpa state check, tanpa pengecekan ketersediaan stok.
- **Impact**: Approval tidak sah, status bisa diubah dari state apa pun/berulang, stok tidak terkunci, fixture dengan stok kurang tetap disetujui.
- **Mitigation / Fix**:
  - Role `admin` saja.
  - Transaksi + `lockForUpdate()` pada baris workflow.
  - Hanya dari status `pending` (selain itu `409`).
  - Cek `stock - reserved >= quantity` (selain itu `422 Insufficient available stock`).
  - Increment `reserved` dan update status dalam transaksi yang sama.
  - Audit approval dicatat.
- **Langkah verifikasi**:
  1. Requester/warehouse memanggil endpoint → `403`, status tetap `pending`.
  2. Admin approve fixture awal (`stock=4, quantity=6`) → `422` dan tidak ada perubahan reserved/status.
  3. Set stok fixture ≥ quantity via admin material update, approve → `200`, `reserved` bertambah, status `approved`; approve ulang → `409`.
  4. Bandingkan perilaku dengan `CismController::decide` (TC-BIZ-01..03).
- **Risiko tersisa**: Fixture demo awal sengaja `stock < quantity`; pastikan test/training memahami approve akan ditolak sampai stok disesuaikan.

---

## F-10 — Manipulasi stok & nama material tanpa role/invariant

- **Issue**: Semua user login dapat mengubah `name`, `stock`, `reserved` fixture material; tidak ada invariant `stock >= reserved >= 0`.
- **Root cause**: Tidak ada `requireRole`, validasi dijalankan tanpa transaksi/lock dan tanpa cek relasi stok vs reserved; tidak ada audit.
- **Impact**: Manipulasi persediaan, stok negatif/reserved melebihi stok, hilangnya jejak audit.
- **Mitigation / Fix**:
  - Role `admin`/`warehouse`; perubahan `name` hanya `admin`.
  - Validasi `stock`/`reserved` numeric min 0.
  - Transaksi + `lockForUpdate()`; nilai baru dihitung lalu ditolak `422` jika `stock < reserved`.
  - Audit perubahan (`changes`, `old`) dicatat.
- **Langkah verifikasi**:
  1. Requester memanggil `/api/materials/update-stock` → `403`.
  2. Warehouse mengubah `stock` saja → `200`; warehouse mengirim `name` → `403`.
  3. Admin mengirim `stock < reserved` atau nilai negatif → `422`, data tidak berubah.
  4. Cek audit `training_material_updated` memuat old/new.
- **Risiko tersisa**: Endpoint edit langsung tetap tersedia untuk admin/warehouse (untuk fixture); pada aplikasi utama mutasi stok sebaiknya selalu lewat `movements` (sudah ada endpoint movement terpisah).

---

## F-11 — Audit logging training tidak persisten

- **Issue**: Endpoint `/api/audit-logs/events` tidak menyimpan event (hanya menghitung baris); `reset()` menghapus audit logging; aksi training lain tidak tercatat.
- **Root cause**: Implementasi logging hanya `count()`; tidak ada insert; reset memanggil delete pada `training_audits`.
- **Impact**: Aktivitas berbahaya tidak dapat dideteksi/diinvestigasi; repudiation.
- **Mitigation / Fix**:
  - Helper `TrainingController::audit()` insert ke `training_audits` (case_key, actor_id, event, details, timestamp).
  - Semua aksi training (report, supplier, request, privilege, upload, workflow, material, reserve, reset, login sukses/gagal) mencatat audit.
  - Endpoint `logging()` benar-benar insert event dan mengembalikan count terbaru.
  - `reset()` tidak lagi menghapus `training_audits`; menambahkan event `training_fixtures_reset`.
- **Langkah verifikasi**:
  1. Panggil tiap endpoint training, lalu cek tabel `training_audits` (atau respons `recorded` pada `/api/audit-logs/events`) bertambah.
  2. Login training gagal/berhasil menghasilkan event `training_login_failed`/`training_login_success`.
  3. Admin reset fixture → baris audit sebelumnya tetap ada + event reset baru.
  4. Scan isi `details` untuk memastikan tidak ada password/token/secret.
- **Risiko tersisa**: Respons 403 generik pada endpoint utama belum dicatat terpusat (yang dicatat: login gagal, disabled account access, aksi sukses, aksi training); audit log belum punya mekanisme tamper-evident/WORM.

---

## F-12 — Token & lifecycle akun lemah

- **Issue**: Token Sanctum tanpa expiry, disimpan di `localStorage`; user nonaktif tetap dapat memakai token lama; logout hanya revoke token saat ini; tidak ada ganti password.
- **Root cause**: `sanctum.expiration = null`; tidak ada middleware cek `active`; status aktif hanya dicek saat login; tidak ada revoke token saat update user; SPA menyimpan token di localStorage.
- **Impact**: Session hijacking jangka panjang, akses user nonaktif tetap berjalan.
- **Mitigation / Fix**:
  - `config/sanctum.php`: expiration default 480 menit (8 jam), dapat diatur via `SANCTUM_EXPIRATION`.
  - Middleware baru `EnsureUserIsActive` (alias `active`) diterapkan ke seluruh route terautentikasi; user nonaktif → `401`, akses dicatat ke audit.
  - `CismController::update()` menghapus semua token user saat akun dinonaktifkan atau role berubah; `destroy()` menghapus token sebelum hapus user.
  - Frontend memakai `sessionStorage` (bukan `localStorage`) dan nilai awal form login dikosongkan.
- **Langkah verifikasi**:
  1. Login user → admin set `active=false` → request `/api/profile` dengan token lama → `401 Account disabled`; cek audit `disabled_account_access_denied`.
  2. Ubah role user → token lama `401`; login ulang dengan token baru berhasil.
  3. Logout → token lama `401`.
  4. Cek `SANCTUM_EXPIRATION=480` dan token lama kadaluarsa setelah batas waktu (atau set nilai kecil untuk uji).
  5. `grep -rn localStorage frontend/src` → tidak ada.
- **Risiko tersisa**: Token masih berupa bearer yang dapat dibaca JavaScript (`sessionStorage`) jika terjadi XSS; belum ada migrasi ke cookie `HttpOnly; Secure; SameSite` (perlu CSRF stateful) dan belum ada endpoint ganti password/revoke-all-sessions eksplisit. Tutup dengan CSP (F-15) dan tambahkan endpoint ganti password sebagai langkah berikutnya.

---

## F-13 — Secret & kredensial hardcoded

- **Issue**: `APP_KEY`, password DB, password role lab hardcoded di `docker-compose.yml`/`postgres-init.sql`; kredensial demo di-hardcode di `App.vue` dan terdokumentasi di `DEMO_ACCOUNTS.md`.
- **Root cause**: Konfigurasi lokal ditulis langsung di source/compose; form login memiliki nilai default kredensial demo.
- **Impact**: Siapa pun dengan akses repo/image mengetahui kredensial; default credential login di bundle frontend.
- **Mitigation / Fix**:
  - `docker-compose.yml` memakai `${APP_KEY:?}`, `${DB_PASSWORD:?}`, `${LAB_DB_PASSWORD:?}`; tanpa nilai di `.env` Compose gagal (fail closed).
  - `postgres-init.sql` dihapus; diganti `backend/docker/postgres-init.sh` yang membaca `$LAB_DB_PASSWORD` dan mengirim via `psql -v lab_password=...` dengan `:'lab_password'`.
  - `.env.example` ditambahkan; `.gitignore` root menambahkan `.env`.
  - `frontend/src/App.vue` mengosongkan default email/password.
  - `README.md` diperbarui: wajib mengisi `.env` dengan nilai unik.
  - `backend/.env.example`: `APP_DEBUG=false`, menambah `TRAINING_LAB_ENABLED`, `SANCTUM_EXPIRATION`, `CORS_ALLOWED_ORIGINS`.
- **Langkah verifikasi**:
  1. `docker compose config` tanpa `.env` → error meminta variabel; dengan `.env` berisi nilai acak → konfigurasi valid.
  2. `grep -rnE "APP_KEY=|cism-local-only|cism-lab-local|Q0lTTVRy" backend docker-compose.yml frontend` → tidak ada secret hardcoded (hanya placeholder/env).
  3. Build frontend lalu scan `dist` untuk password demo/email default → tidak ada.
  4. Pastikan `.env` tidak ter-stage (`git status`).
- **Risiko tersisa**: `DatabaseSeeder.php` masih membuat akun demo dengan password `CismDemo!2026` dan `DEMO_ACCOUNTS.md` mencantumkannya (kebutuhan aplikasi pelatihan); wajib rotasi/hapus sebelum penggunaan non-lab. File `.env` root pada environment ini dimiliki root dan kosong; operator harus mengisinya (mis. via `sudo`) agar stack bisa start.

---

## F-14 — Eksposur jaringan & tanpa TLS

- **Issue**: Port web di-bind `0.0.0.0:8888`, `APP_URL=http://0.0.0.0:8888`, HTTP plaintext; README menyebut localhost:8081.
- **Root cause**: Perubahan konfigurasi Compose tidak mengikuti desain lokal-only; tidak ada TLS.
- **Impact**: Aplikasi dapat diakses dari jaringan lain; sniffing kredensial/token.
- **Mitigation / Fix**:
  - `docker-compose.yml` ports kembali ke `127.0.0.1:${CISM_HTTP_PORT:-8081}:80`.
  - `APP_URL` menjadi `http://127.0.0.1:${CISM_HTTP_PORT:-8081}`.
  - README diselaraskan (8081, localhost).
- **Langkah verifikasi**:
  1. `docker compose config | grep -A3 ports` → `127.0.0.1:8081:80`.
  2. `ss -ltnp | grep 8081` → listen di `127.0.0.1`, bukan `0.0.0.0`.
  3. Akses dari host lain di LAN → connection refused.
- **Risiko tersisa**: Trafik lokal masih HTTP plaintext; untuk akses remote wajib pasang TLS reverse proxy (HSTS) dan firewall. Belum ada sertifikat/TLS di repo.

---

## F-15 — Missing security headers & CSP

- **Issue**: nginx/Apache tidak mengirim CSP, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, HSTS; frontend memuat Google Fonts eksternal.
- **Root cause**: Konfigurasi reverse proxy hanya proxy_pass tanpa header keamanan.
- **Impact**: Clickjacking, MIME sniffing, eksfiltrasi resource eksternal, memperparah risiko XSS.
- **Mitigation / Fix**:
  - `frontend/nginx.conf`: `server_tokens off`; menambah CSP (`default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; ... frame-ancestors 'none'`), `X-Content-Type-Options nosniff`, `X-Frame-Options DENY`, `Referrer-Policy no-referrer`, `Permissions-Policy`.
  - `backend/docker/apache.conf`: menambah header `nosniff`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy` (via `mod_headers`).
- **Langkah verifikasi**:
  1. `curl -sI http://127.0.0.1:8081/` → memuat seluruh header keamanan dan CSP.
  2. `curl -sI http://127.0.0.1:8081/api/profile` → header keamanan ada.
  3. Buka UI di browser: konsol tidak melaporkan pelanggaran CSP; login dan render tabel berfungsi; download CSV tetap bekerja.
- **Risiko tersisa**: CSP masih mengizinkan `'unsafe-inline'` untuk style dan domain Google Fonts eksternal; belum ada HSTS (karena HTTP lokal). Idealnya font di-host lokal dan style inline di-nonce.

---

## F-16 — Rate limiting & anti brute-force

- **Issue**: Hanya login/sessions throttle `20,1`; tidak ada limit per akun, endpoint mahal tanpa limit; timing login berbeda untuk email tidak dikenal.
- **Root cause**: Tidak ada `RateLimiter::for` per akun; limiter statis per IP; tidak ada dummy hash.
- **Impact**: Brute-force/credential stuffing terdistribusi, DoS endpoint laporan/upload.
- **Mitigation / Fix**:
  - `AppServiceProvider` mendefinisikan limiter:
    - `login` & `training-auth`: 5/menit per email+IP dan 20/menit per IP.
    - `api`: 120/menit per user/IP.
    - `reports`: 20/menit; `uploads`: 10/menit; `training`: 30/menit.
  - `routes/api.php` memasang `throttle:login`, `throttle:training-auth`, `throttle:api`, `throttle:reports`, `throttle:uploads`, `throttle:training`.
  - `CismController::login()` menjalankan `Hash::check` dengan dummy bcrypt hash ketika user tidak ditemukan agar timing seragam.
- **Langkah verifikasi**:
  1. Kirim 6 kali login gagal untuk email sama dalam 1 menit → request setelah ambang `429`.
  2. Login email tidak dikenal vs password salah → status/body sama dan waktu respons relatif seragam.
  3. Panggil `/api/reports/inventory` >20 kali dalam 1 menit → `429`.
  4. Pastikan limiter tidak memblokir penggunaan normal (login sukses berulang dalam batas).
- **Risiko tersisa**: Tidak ada lockout permanen/captcha/MFA; penyerang dengan banyak IP tetap dapat mencoba password lemah. Akun demo tetap memakai password bersama.

---

## F-17 — CSV/formula injection

- **Issue**: Nilai sel dari input (nama material/supplier) diekspor apa adanya via `fputcsv`; nilai berawalan `=`, `+`, `-`, `@`, tab/CR dapat dieksekusi sebagai formula di spreadsheet.
- **Root cause**: Tidak ada sanitasi nilai sebelum menulis CSV.
- **Impact**: Formula injection saat file laporan dibuka di Excel/LibreOffice.
- **Mitigation / Fix**:
  - `CismController::report()` menambahkan `$sanitize`: string yang setelah `ltrim` diawali `=`, `+`, `-`, `@`, `\t`, `\r` diberi prefix `'` sebelum `fputcsv`.
- **Langkah verifikasi**:
  1. Buat material/supplier dengan nama `=1+1` atau `=cmd|' /C calc'!A0`.
  2. Export CSV inventory/movements → buka teks: sel berawalan `'=`, bukan formula; di spreadsheet tampil sebagai teks.
  3. Nilai normal tidak berubah (tidak ada prefix berlebih).
- **Risiko tersisa**: Format CSV lain (delimiter/tab) dan perilaku aplikasi spreadsheet tertentu tetap perlu kebijakan buka aman; sanitasi hanya di dua laporan yang ada.

---

## F-18 — Hardening container

- **Issue**: Container berjalan dengan default (nginx/apache master root), tanpa cap drop, read-only FS, resource limit, atau image pin/scan.
- **Root cause**: Dockerfile/Compose default; tidak ada konfigurasi keamanan runtime.
- **Impact**: Blast radius lebih besar jika aplikasi/container terkompromi; DoS resource.
- **Mitigation / Fix**:
  - `docker-compose.yml`: semua service diberi `security_opt: ["no-new-privileges:true"]`, `mem_limit`, `cpus`, `pids_limit` (db 512m/1cpu/256pid; backend 512m/1cpu/256pid; frontend 128m/0.5cpu/128pid).
  - Port publik hanya localhost (lihat F-14).
- **Langkah verifikasi**:
  1. `docker compose config` menampilkan limit dan `no-new-privileges`.
  2. `docker inspect <container> | jq '.[0].HostConfig.Memory, .[0].HostConfig.SecurityOpt'` sesuai konfigurasi.
  3. Uji beban sederhana untuk memastikan limit tidak mengganggu operasi normal.
- **Risiko tersisa**: Proses master Apache/nginx masih default root di dalam container; belum ada `cap_drop: ALL`, filesystem `read_only`, user non-root eksplisit, pin image digest, dan scan Trivy di CI. Perlu pengujian runtime sebelum mengubah user/port container.

---

## F-19 — Endpoint lab terekspos di produksi

- **Issue**: 17 route Training Lab aktif pada deployment normal meski dokumentasi menyatakan tidak ada Practice Lab.
- **Root cause**: Route di-mount langsung di `routes/api.php` tanpa feature flag.
- **Impact**: Attack surface tersembunyi; memperbesar dampak F-01..F-11.
- **Mitigation / Fix**:
  - `config/app.php` menambah `'training_lab' => (bool) env('TRAINING_LAB_ENABLED', false)`.
  - `routes/api.php` membungkus `/sessions` dan seluruh route training dengan `if (config('app.training_lab'))`.
  - Compose default `TRAINING_LAB_ENABLED: "false"`; `.env.example`/backend `.env.example` menampilkan opsi.
  - Bila mode training aktif, semua aksi tetap dibatasi role (F-03).
- **Langkah verifikasi**:
  1. Jalankan stack default; panggil semua endpoint training dengan token apa pun → `404`.
  2. Set `TRAINING_LAB_ENABLED=true` + restart backend; endpoint tersedia dan role check berlaku.
  3. `php artisan route:list` memastikan route training tidak terdaftar saat flag false.
- **Risiko tersisa**: Dokumentasi lab (`DEMO_ACCOUNTS.md`/README) tetap menyebut fixture pelatihan; operator harus memastikan flag false di deployment non-training.

---

## F-20 — Observasi lain

- **Issue**:
  - Admin dapat menghapus/menonaktifkan diri sendiri atau admin aktif terakhir.
  - `search` pada `index` belum dibatasi panjang eksplisit.
  - Tidak ada `config/cors.php`; default CORS belum eksplisit.
  - IP audit di belakang nginx proxy belum memakai trusted proxy config.
  - Dependency belum diaudit (`composer audit`/`npm audit`); error/denial 403 umum belum tercatat terpusat.
- **Root cause**: Validasi/guard akun belum lengkap; konfigurasi lintas-origin/Proxy belum didefinisikan; CI belum menjalankan audit.
- **Impact**: Hilangnya admin terakhir, query search tak terbatas, CORS permisif (potensial), IP audit tidak akurat, CVE dependency tidak terdeteksi.
- **Mitigation / Fix**:
  - `CismController::update/destroy`:
    - Tolak self-demotion, self-disable, self-delete (`422`).
    - Tolak menghapus/menonaktifkan admin aktif terakhir (`422`).
    - Revoke token pada perubahan role/status/hapus.
  - `index()` memvalidasi `search` `nullable|string|max:120`.
  - Menambahkan `backend/config/cors.php` dengan origin eksplisit dari `CORS_ALLOWED_ORIGINS` (default `http://127.0.0.1:8081,http://localhost:8081`, `supports_credentials=false`).
  - Middleware `EnsureUserIsActive` mencatat akses akun nonaktif ke audit.
- **Langkah verifikasi**:
  1. Uji admin self-disable/demote/delete → `422`; hapus/nonaktifkan admin terakhir → `422`.
  2. Kirim `GET /api/materials?search=<121+ karakter>` → `422`.
  3. Request lintas origin dari origin tak diizinkan → tidak ada header `Access-Control-Allow-Origin`; origin diizinkan → ada.
  4. `composer audit` dan `npm audit --omit=dev` dijalankan di CI; hasil Critical/High harus ditutup/diterima terdokumentasi.
- **Risiko tersisa**:
  - Trusted proxy belum dikonfigurasi (`X-Forwarded-For` tidak dipercaya; IP audit di container backend dapat menunjukkan IP proxy internal, bukan IP klien asli). Perbaiki dengan `trustProxies` hanya untuk IP network nginx.
  - Audit 403/401 umum (selain disabled account dan login gagal) belum dicatat terpusat.
  - Audit dependency belum dijalankan di lingkungan ini; lakukan di CI.
  - Session driver `database` tetap aktif untuk guard web; pastikan tidak ada cookie session dipakai untuk auth API.

---

## Verifikasi global yang disarankan

```bash
# 1. Konfigurasi & secret
cp .env.example .env   # isi APP_KEY, DB_PASSWORD, LAB_DB_PASSWORD (gunakan nilai acak; di environment ini .env root perlu diisi operator)
docker compose config
git grep -nE "APP_KEY=|POSTGRES_PASSWORD|cism-local-only|cism-lab-only|CismDemo" -- ':!DEMO_ACCOUNTS.md' ':!backend/database/seeders/DatabaseSeeder.php'

# 2. Build & test
sudo docker compose up --build -d
sudo docker compose ps
curl -sI http://127.0.0.1:8081/ | grep -iE 'content-security|x-content-type|x-frame|referrer|permissions'
curl -s http://127.0.0.1:8081/up

# 3. Smoke API (ganti BASE dan token)
BASE=http://127.0.0.1:8081/api
ADMIN=$(curl -s -X POST "$BASE/login" -H 'Content-Type: application/json' -d '{"email":"admin@cism.local","password":"CismDemo!2026"}' | jq -r .token)
curl -s "$BASE/users" -H "Authorization: Bearer $ADMIN" | jq '.data[0] | keys'
curl -s -o /dev/null -w '%{http_code}\n' -X POST "$BASE/reports/inventory/preview" -H "Authorization: Bearer $ADMIN" -H 'Content-Type: application/json' -d '{"search":"x"}'  # default: 404

# 4. Training mode test (opsional, hanya lab lokal)
# set TRAINING_LAB_ENABLED=true, restart backend, lalu jalankan TC-TRN-01..05 dan TC-BIZ-05
```

## Ringkasan risiko residual utama

1. Token API masih dapat dibaca JavaScript (`sessionStorage`) sampai migrasi ke cookie HttpOnly + CSRF; belum ada endpoint ubah password/revoke-all.
2. Password akun demo dan fixture training masih default di seeder/dokumentasi; hanya boleh untuk lab lokal.
3. Container masih menjalankan master process sebagai root; belum ada cap_drop/read_only/pin digest/scan image di CI.
4. Tidak ada TLS untuk akses web; bind sudah localhost sehingga hanya untuk lokal, tetapi wajib TLS bila diakses remote.
5. Audit 403 umum dan trusted proxy belum lengkap; audit dependency belum dijalankan di lingkungan ini.
6. CSP masih mengizinkan style inline dan Google Fonts eksternal; host font lokal di masa depan.
7. Kuota upload training bersifat global direktori dan belum ada antivirus scanning.
