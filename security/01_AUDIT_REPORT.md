# Security Audit Report — CISM (lab-cism)

Tanggal: 2026-12-17
Scope: source code, konfigurasi Docker/Compose, API Laravel, frontend Vue.
Metode: static review (manual + pattern search), review konfigurasi/routing/authorization, tanpa exploit terhadap instance live.

## 1. Ringkasan eksekutif

Aplikasi CISM terdiri dari API Laravel 12 (`backend/`) dan SPA Vue 3 (`frontend/`) dengan PostgreSQL. Aplikasi ekspos **dua permukaan serangan**:

1. **CISM utama** (`CismController`) — alur bisnis inventory, RBAC server-side dasar sudah ada, transaksi stok memakai `lockForUpdate()`.
2. **Training Lab** (`TrainingController`) — seluruh endpoint lab dipasang di router API produksi (`routes/api.php:9-25`) dan dapat dipanggil oleh **semua user terautentikasi**, bukan hanya admin/peserta lab.

Temuan paling kritis: **SQL injection** pada endpoint training report, **kebocoran password hash/remember_token** pada endpoint users, dan **broken access control/IDOR/privilege escalation** pada endpoint training. Beberapa endpoint training memang tampak sengaja rentan untuk pelatihan, tetapi karena di-mount di API produksi dan hanya dicek `auth()->check()`, dampaknya melampaui fixture lab (akses lintas role, DoS, integritas data).

### Distribusi temuan

| Severity | Jumlah |
|---|---|
| Critical | 1 |
| High | 3 |
| Medium | 8 |
| Low | 5 |

### Positif (kontrol yang sudah baik)

- `CismController::decide` dan `issue` memakai DB transaction + `lockForUpdate()` (tidak ada race oversell pada alur utama).
- Validasi input memakai Laravel validator; query utama memakai query builder binding (tidak ada SQLi di `CismController`).
- Table whitelist pada `index/store/update/destroy` mencegah arbitrary table.
- Password Laravel `hashed` cast + `Hash::check`, `password` di-hide di model User.
- SDS disimpan di private disk (`storage/app/private`) dan diunduh lewat controller (tidak langsung web-served).
- `APP_DEBUG=false` di Compose; DB port tidak dipublikasikan; frontend dan backend satu origin via reverse proxy nginx `/api/`.
- Role check server-side pada endpoint CISM utama (dashboard, users, suppliers, approval, reports, movements, documents).
- Tidak ditemukan `v-html`/`innerHTML` di frontend (escaping Vue aktif).

---

## 2. Temuan detail

### F-01 — SQL Injection pada training report (Critical)

- **CWE**: CWE-89
- **Lokasi**: `backend/app/Http/Controllers/TrainingController.php:35`, route `POST /api/reports/inventory/preview` (`backend/routes/api.php:16`)
- **Kode**: `SELECT ... FROM (...) AS demo WHERE name LIKE '%{$search}%'`
- **Auth**: cukup `auth()->check()` (semua role terautentikasi; lihat F-03)
- **Bukti**: parameter `search` diinterpolasi langsung ke SQL. Payload `' UNION SELECT ... --` atau boolean-based injection memungkinkan baca data lain di DB `cism_training` (tabel `training_lab`, `training_audits`), error-based leak, dan potensi DoS query.
- **Dampak**: eksfiltrasi data training DB, integritas fixture, pivot ke data lain bila role DB lebih luas. Authorization hanya dibatasi role DB `cism_lab` (NOSUPERUSER).
- **Remediasi**: gunakan parameter binding (`where('name','ilike',"%{$search}%")`), validasi/escape wildcard `%`/`_`, whitelist kolom, batasi panjang. Tambahkan authorization role eksplisit.

### F-02 — Kebocoran password hash & remember_token via API users (High)

- **CWE**: CWE-200 / CWE-522
- **Lokasi**: `backend/app/Http/Controllers/CismController.php:28` (`GET /api/users`) dan `:33` (`PUT /api/users/{id}` return value), route `routes/api.php:13-14`
- **Akar masalah**: `DB::table('users')->...` mengembalikan seluruh kolom, termasuk `password`, `remember_token`, `email_verified_at`.
- **Auth**: admin-only, tetapi respons juga dirender di tabel frontend (6 kolom pertama memuat `password`), sehingga hash terekspos di UI/log/browser cache.
- **Dampak**: kebocoran hash bcrypt untuk offline cracking, token remember, exposure PII; memperbesar dampak jika admin token dicuri.
- **Remediasi**: pilih kolom eksplisit (`id,name,email,role,active,created_at`) di semua query/list/detail/update user; jangan pernah return model mentah. Tambahkan regression test yang memastikan field terlarang tidak ada.

### F-03 — Broken access control pada endpoint Training Lab (High)

- **CWE**: CWE-862
- **Lokasi**: `backend/app/Http/Controllers/TrainingController.php:13-29`, `backend/routes/api.php:16-24`
- **Detail**: `run()` hanya memeriksa `auth()->check()` untuk semua case kecuali `authentication`. Endpoint berikut dapat dipanggil Requester/Warehouse/Admin tanpa pembatasan role:
  - `/api/suppliers/notes` (ubah supplier fixture)
  - `/api/users/access` (ubah role fixture)
  - `/api/requests/approval` (approve workflow fixture)
  - `/api/materials/update-stock` (ubah stok/reserved)
  - `/api/inventory/reservations` (reservasi)
  - `/api/audit-logs/events` (logging)
  - `/api/documents/check` (upload file)
  - `/api/requests/inspection` (baca request)
- Hanya `/api/admin/fixtures/reset` yang mengecek role admin (`TrainingController.php:104`).
- **Dampak**: eskalasi hak, perubahan data oleh role terendah, pelanggaran prinsip least privilege. Endpoint lab terpapar di deployment produksi meski dokumentasi menyatakan tidak ada menu Practice Lab.
- **Remediasi**: matikan seluruh route training kecuali `APP_ENV=training/lab` (feature flag), atau pindahkan ke route file/middleware terpisah; tambahkan role middleware per case (requester hanya request inspection miliknya, admin untuk approval/privilege, warehouse untuk material/upload); audit setiap akses.

### F-04 — IDOR pada detail request training (High)

- **CWE**: CWE-639
- **Lokasi**: `backend/app/Http/Controllers/TrainingController.php:46-51`, route `POST /api/requests/inspection`
- **Detail**: query `where('case_key','request')->where('id',$id)` tanpa filter `owner_id`/role. Requester dapat membaca fixture request milik requester lain (`owner_id` user 3/4).
- **Dampak**: kebocoran isi request milik user lain (data pelatihan; pola sama dengan kebocoran data bisnis jika dipakai ulang).
- **Remediasi**: filter `owner_id = auth()->id()` untuk requester; admin boleh membaca semua; kembalikan 404 (bukan 403) untuk mencegah enumeration.

### F-05 — Privilege escalation pada `/api/users/access` (High)

- **CWE**: CWE-269
- **Lokasi**: `backend/app/Http/Controllers/TrainingController.php:53-59`
- **Detail**: user terautentikasi mana pun dapat mengubah `role` baris `case_key='privilege'` ke `admin`. Tidak ada check role aktor, tidak ada audit, tidak ada validasi target. Saat ini hanya menulis `training_lab`, namun pola ini adalah eskalasi hak langsung dan fixture dapat dibaca/dipakai alur lain.
- **Dampak**: eskalasi hak; jika logika disalin ke tabel users utama menjadi admin takeover.
- **Remediasi**: require `role === 'admin'`, tolak perubahan role ke admin tanpa kontrol tambahan, catat audit before/after. Untuk app utama: batasi perubahan role, cegah admin menghapus/menonaktifkan diri atau admin terakhir.

### F-06 — Authentication bypass pada `/api/sessions` (Medium)

- **CWE**: CWE-287
- **Lokasi**: `backend/app/Http/Controllers/TrainingController.php:68-73`, route `routes/api.php:9`
- **Detail**: `password` nullable dan tidak pernah diverifikasi; cukup `email === 'training@cism.local'` untuk mendapat `authentication:true` dan string `session: training-session-only`. Endpoint tidak terautentikasi, ada throttle 20/min, tetapi tidak mencatat audit sukses/gagal.
- **Dampak**: dalam konteks lab, akun training dapat "login" tanpa password. String session bukan token Sanctum valid sehingga belum memberi akses endpoint terproteksi, tetapi pola ini berbahaya jika dianggap kredensial.
- **Remediasi**: verifikasi `password_hash` yang sudah ada di fixture (`Hash::check($d['password'], $row->password_hash)`), wajibkan password, gunakan token Sanctum nyata bila perlu sesi, catat audit.

### F-07 — Race condition / TOCTOU pada reservasi stok training (Medium)

- **CWE**: CWE-362 / CWE-367
- **Lokasi**: `backend/app/Http/Controllers/TrainingController.php:90-94`, route `POST /api/inventory/reservations`
- **Detail**: cek `stock - reserved < quantity`, lalu `usleep(250000)`, lalu `increment('reserved')` tanpa transaction/lock/atomic conditional update. Dua request paralel dapat lolos cek yang sama dan membuat `reserved > stock`.
- **Dampak**: oversell/over-reservation, stok negatif efektif (`available = stock - reserved < 0`), integritas data rusak.
- **Remediasi**: `DB::transaction` + `lockForUpdate` seperti `CismController::decide`, atau atomic update bersyarat `UPDATE ... SET reserved = reserved + ? WHERE id = ? AND stock - reserved >= ?` lalu cek affected rows.
- **Catatan**: alur utama `CismController::decide`/`issue`/`movement` sudah lock; pertahankan dan tambahkan test konkurensi.

### F-08 — Upload file tanpa allowlist tipe + tanpa kuota/scan (Medium)

- **CWE**: CWE-434 / CWE-400
- **Lokasi**: `backend/app/Http/Controllers/TrainingController.php:61-66`, route `POST /api/documents/check`
- **Detail**: `file|max:10240` tanpa `mimes`/`extensions`/content check; semua user terautentikasi bisa upload file apa pun (termasuk executable/HTML/SVG/arsip) hingga 10MB, disimpan permanen di `storage/app/private/training-lab`, nama asli dikembalikan. Tidak ada kuota per user, tidak ada antivirus, cleanup hanya lewat reset admin.
- **Dampak**: disk exhaustion (DoS), penyimpanan malware, potensi stored XSS bila file nanti disajikan inline, risiko jika path traversal di masa depan. Saat ini file di private disk sehingga bukan direct RCE.
- **Remediasi**: allowlist MIME + ekstensi (PDF saja untuk SDS, atau tipe terbatas untuk lab), verifikasi magic bytes, batas ukuran lebih kecil, quota per user, nama file disanitasi/acak, antivirus scan opsional, cleanup terjadwal, `Content-Disposition: attachment` + `X-Content-Type-Options: nosniff` saat download.

### F-09 — State machine / approval workflow bypass (Medium)

- **CWE**: CWE-841 / CWE-862
- **Lokasi**: `backend/app/Http/Controllers/TrainingController.php:75-79`, route `POST /api/requests/approval`
- **Detail**: user mana pun dapat mengubah status fixture workflow menjadi `approved` tanpa cek role admin, tanpa cek status saat ini (`pending`), tanpa reservasi stok (`reserved` tidak diubah), dan berulang kali. Fixture awal `stock=4, quantity=6` (stok kurang) tetap bisa di-approve.
- **Dampak**: pelanggaran alur persetujuan satu tahap, stok tidak dikunci, approve tidak sah.
- **Remediasi**: role admin-only, cek status `pending` dengan lock, reservasi stok atomik atau tolak jika stok kurang (selaras `CismController::decide`), catat approved_by/audit.

### F-10 — Manipulasi stok & nama material tanpa validasi/role (Medium)

- **CWE**: CWE-862 / CWE-20
- **Lokasi**: `backend/app/Http/Controllers/TrainingController.php:81-88`, route `POST /api/materials/update-stock`
- **Detail**: semua user terautentikasi dapat mengubah `name`, `stock`, `reserved` fixture material; tidak ada role check, tidak ada invariant `stock >= reserved >= 0`, tidak ada audit, dan nilai `stock`/`reserved` bisa diubah terpisah.
- **Dampak**: manipulasi persediaan, stok negatif/reserved melebihi stok, audit trail hilang.
- **Remediasi**: role warehouse/admin, validasi invariant `stock >= reserved`, gunakan mutasi tercatat (movement) bukan edit langsung, audit before/after.

### F-11 — Audit logging tidak persisten pada endpoint training (Medium)

- **CWE**: CWE-778
- **Lokasi**: `backend/app/Http/Controllers/TrainingController.php:96-100`, `:102-113`
- **Detail**: `logging()` hanya menghitung baris `training_audits` dan mengembalikan event, tidak pernah insert. `reset()` menghapus audit logging. Semua aksi training lain (SQLi attempt, perubahan role, upload, approval, stock change) tidak tercatat. `TrainingController` juga tidak memakai `CismController::log` yang menulis `audit_logs`.
- **Dampak**: aktivitas berbahaya tidak dapat dideteksi/diinvestigasi; incident response buta.
- **Remediasi**: insert audit record untuk setiap event sukses/gagal dengan user_id, IP, timestamp, details terstruktur; jaga audit append-only (hapus hanya lewat prosedur terkontrol), jangan hapus audit saat reset.

### F-12 — Manajemen token & lifecycle akun lemah (Medium)

- **CWE**: CWE-613 / CWE-613
- **Lokasi**: `backend/config/sanctum.php:50` (`expiration => null`), `backend/app/Http/Controllers/CismController.php:19,20`, `frontend/src/App.vue:7,16`
- **Detail**:
  - Token Sanctum tanpa expiry; token tidak pernah dirotasi.
  - Token disimpan di `localStorage` (`token`), rentan dicuri jika XSS/Bahaya ekstensi.
  - `active` hanya dicek saat login; user yang dinonaktifkan tetap bisa memakai token lama (tidak ada middleware cek `active`). `logout` hanya revoke current token.
  - Tidak ada endpoint ganti password / revoke all sessions.
- **Dampak**: session hijacking jangka panjang, akses user nonaktif tetap berjalan.
- **Remediasi**: set expiry token (mis. 8–24 jam) + sliding/refresh; gunakan cookie `HttpOnly; Secure; SameSite` atau setidaknya memory storage + CSP ketat; middleware `EnsureUserIsActive` pada semua route auth; revoke semua token saat disable/reset password; endpoint ubah password dengan re-auth.

### F-13 — Secret & kredensial hardcoded / default (Medium)

- **CWE**: CWE-798
- **Lokasi**: `docker-compose.yml:21,27-28,32-33`, `frontend/src/App.vue:7`, `DEMO_ACCOUNTS.md`, `backend/.env.example`
- **Detail**:
  - `APP_KEY` hardcoded di compose (`base64:Q0lTTVRyYWluaW5n...`).
  - Password DB `cism-local-only`, `cism-lab-local` hardcoded; role lab dibuat dengan password statis di `backend/docker/postgres-init.sql`.
  - Kredensial default `admin@cism.local` / `CismDemo!2026` di-hardcode sebagai nilai awal form login (`App.vue:7`); semua akun demo memakai password sama dan terdokumentasi.
  - `frontend/src/App.vue` juga berisi default password di bundle JS.
- **Dampak**: siapa pun yang punya akses repo/image tahu kredensial; cocok untuk lab lokal, tidak aman di luar itu. Sesuai catatan README, hanya untuk training; risiko nyata jika deployment melampaui lokal.
- **Remediasi**: jangan hardcode secret; pakai env/secret manager; generate `APP_KEY` unik; hapus default kredensial dari bundle frontend; enforce ganti password saat pertama login; dokumentasikan larangan reuse.

### F-14 — Eksposur jaringan & tidak ada TLS (Medium)

- **CWE**: CWE-1327 / CWE-319
- **Lokasi**: `docker-compose.yml:44` (working tree: `0.0.0.0:${CISM_HTTP_PORT:-8888}:80`), `:22` (`APP_URL: http://0.0.0.0:8888`), `frontend/nginx.conf`
- **Detail**: port web di-bind ke `0.0.0.0` (berbeda dari README yang menyebut lokal-only dan port 8081), HTTP plaintext, tanpa TLS. Backend `/up` diproxy. Database tidak dipublish (baik), backend hanya internal network (baik).
- **Dampak**: akses jaringan lokal/LAN, sniffing kredensial/token, exposure unintended di mesin yang punya interface publik.
- **Remediasi**: bind `127.0.0.1:${CISM_HTTP_PORT:-8081}:80` sesuai desain lokal; dokumentasi diselaraskan; jika di luar lokal wajib TLS + HSTS + firewall.

### F-15 — Missing security headers & CSP (Low)

- **CWE**: CWE-693
- **Lokasi**: `frontend/nginx.conf`, `backend/docker/apache.conf`
- **Detail**: tidak ada `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, `Strict-Transport-Security`. Frontend memuat Google Fonts eksternal (`frontend/src/style.css:1`), memperluas supply chain/CSP.
- **Dampak**: clickjacking, MIME sniffing, eksfiltrasi lewat resource eksternal; memperparah risiko XSS (localStorage token).
- **Remediasi**: tambahkan header di nginx (dan apache untuk `/api`), CSP `default-src 'self'` (izinkan font lokal atau domain font secara eksplisit), `frame-ancestors 'none'`, `nosniff`, `Referrer-Policy: no-referrer`.

### F-16 — Rate limiting & anti brute-force tidak memadai (Low)

- **CWE**: CWE-307
- **Lokasi**: `routes/api.php:8-9`, `CismController.php:19`
- **Detail**: hanya `/login` dan `/sessions` yang throttle `20,1`; tidak ada lockout per akun, tidak ada captcha/backoff progresif, tidak ada throttling untuk endpoint berat (`/reports/inventory`, upload, query training). Login gagal mengembalikan respons sama untuk user tidak ada/salah password/nonaktif (baik), tetapi timing berbeda saat user tidak ada (tidak menjalankan `Hash::check`). Akun demo memakai password lemah/bersama.
- **Dampak**: brute-force terdistribusi, credential stuffing, DoS endpoint/CSV.
- **Remediasi**: rate limit per IP+email, lockout bertahap, throttle endpoint mahal (report/upload/reservasi), password policy lebih kuat, dummy hash untuk user tidak ada agar timing seragam.

### F-17 — CSV injection pada ekspor laporan (Low)

- **CWE**: CWE-1236
- **Lokasi**: `CismController.php:45` (`fputcsv`), input nama material/supplier dari admin
- **Detail**: nilai sel yang diawali `=`, `+`, `-`, `@`, tab/CR dapat dieksekusi sebagai formula saat CSV dibuka di spreadsheet.
- **Dampak**: formula injection saat laporan dibuka (walau input berasal admin).
- **Remediasi**: prefix nilai yang diawali karakter formula dengan `'` atau spasi, atau sanitasi saat export; dokumentasikan.

### F-18 — Containers tidak di-hardening (Low)

- **CWE**: CWE-250 / CWE-400
- **Lokasi**: `backend/Dockerfile`, `frontend/Dockerfile`, `docker-compose.yml`
- **Detail**: tidak ada `USER` non-root eksplisit (nginx/apache default master root), tidak ada `read_only`, `cap_drop`, `security_opt`, limit CPU/memory/pids, healthcheck frontend tidak ada, image berbasis `php:8.3-apache`/`nginx:alpine` tanpa pin digest.
- **Dampak**: dampak container escape/DoS lebih besar; blast radius.
- **Remediasi**: non-root user untuk app, `cap_drop: ALL`, `read_only: true` + tmpfs, limit resources, pin digest, scan image (Trivy).

### F-19 — Endpoint lab terekspos di produksi / dokumentasi tidak konsisten (Medium)

- **CWE**: CWE-489 / CWE-1059
- **Lokasi**: `backend/routes/api.php:9-25`, `DEMO_ACCOUNTS.md:12`, `README.md:14-16`, `frontend/nginx.conf:5`
- **Detail**: dokumentasi menyatakan "There is no Practice Lab menu or participant-facing walkthrough", tetapi 17 endpoint training aktif di API produksi dan dapat dipanggil langsung. `nginx.conf` menyembunyikan `README/DEMO_ACCOUNTS/VULNERABILITY/TEST_RESULT.md` tetapi file tidak ada di `dist` (bukan mitigasi API). Ini adalah akar yang memperbesar F-01..F-11.
- **Dampak**: attack surface tersembunyi yang tidak sesuai desain, mudah ditemukan lewat enumerasi route.
- **Remediasi**: feature-gate training routes (`if (config('app.training_lab'))`), jangan deploy ke produksi; tambahkan test yang memastikan route training `404` saat mode normal.

### F-20 — Observasi lain (Low)

- **Session DB**: `SESSION_DRIVER=database` dipakai, tetapi API stateless Sanctum; cookie web guard default aktif — pastikan tidak ada session cookie dipakai untuk auth API.
- **CORS**: tidak ada `config/cors.php`; verifikasi perilaku default `HandleCors` (jangan `allowed_origins: *` dengan credentials). Same-origin proxy saat ini membatasi kebutuhan.
- **Audit log** (`audit_logs.details`) menyimpan `json_encode($details)`; jangan pernah log password/token/secret; `ip` diambil dari request tanpa trust proxy config (bisa spoof bila di belakang proxy).
- **Error response**: login/validasi Laravel mengembalikan detail; `APP_DEBUG=false` di Compose (baik), pastikan tidak pernah true di deployment.
- **Index/tables**: pencarian memakai `ilike` dengan binding (baik); tetap batasi ukuran `search` (sudah max 120 di report; index search belum dibatasi eksplisit, bisa diperpanjang).
- **`CismController::destroy` users**: tidak mencegah admin menghapus diri sendiri/admin terakhir, dan tidak revoke token; integritas akun.
- **`CismController::update` users**: mengizinkan `role`/`active` tanpa larangan self-demotion/last-admin; sejalan dengan F-12 dan F-02.

---

## 3. Prioritas remediasi

| Prioritas | Temuan | Aksi |
|---|---|---|
| P0 (segera) | F-01, F-03, F-04, F-05 | Perbaiki SQLi, matikan/otorisasi route training, perbaiki IDOR & privilege |
| P1 | F-02, F-06, F-07, F-09, F-10, F-11, F-19 | Hilangkan kebocoran hash, auth bypass, race, workflow, logging, feature-gate |
| P2 | F-08, F-12, F-13, F-14 | Upload validation, token lifecycle, secrets, bind localhost |
| P3 | F-15, F-16, F-17, F-18, F-20 | Hardening header, rate limit, CSV, container |

## 4. Asumsi & keterbatasan

- Audit statis; tidak ada exploit yang dijalankan, tidak ada scanning dependency (composer.lock/package-lock belum diaudit dengan `composer audit`/`npm audit`).
- Severity memperhitungkan konteks aplikasi pelatihan lokal; F-01/F-05 akan naik menjadi Critical jika `training_lab` disatukan dengan data produksi atau endpoint dapat dijangkau tanpa autentikasi.
- `docker-compose.yml` sedang dimodifikasi di working tree (port menjadi `0.0.0.0:8888`); temuan F-14 mengacu kondisi saat ini.
