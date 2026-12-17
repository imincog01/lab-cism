# Analisa Keamanan Aplikasi CISM (lab-cism)

Tanggal analisa: 2026-12-17
Objek: source code backend Laravel 12, frontend Vue 3, konfigurasi Docker/Compose/nginx/Apache.
Metode: review statis manual terhadap routing, controller, model, migrasi, seeder, konfigurasi, dan Docker; tanpa exploit live.

Dokumen pendukung:
- `security/01_AUDIT_REPORT.md` — laporan audit lengkap
- `security/02_SECURITY_REQUIREMENTS.md` — security requirements
- `security/03_THREAT_MODEL.md` — threat modeling
- `security/04_SECURITY_TEST_PLAN.md` — security test plan

---

## 1. Gambaran arsitektur & permukaan serangan

```
Browser (Vue SPA, token di localStorage)
   │  HTTP :8888 (0.0.0.0, tanpa TLS)
   ▼
nginx frontend ── /api/ proxy ──► Apache + Laravel (backend)
                                    │        │
                                    ▼        ▼
                         PostgreSQL cism   PostgreSQL cism_training
                         (data utama)      (fixture Training Lab)
                                    │
                                    ▼
                         storage/app/private (SDS PDF + training upload)
```

Dua permukaan utama:

1. **CISM utama** — `CismController.php`: auth Sanctum, RBAC admin/warehouse/requester, inventory, request-approval-issue, SDS, report CSV, audit.
2. **Training Lab** — `TrainingController.php`: 10 endpoint lab yang di-mount langsung di `backend/routes/api.php:9-25` pada deployment yang sama.

Kontrol keamanan yang sudah baik:
- Transaksi approval/issue/movement utama memakai `DB::transaction` + `lockForUpdate()` (`CismController.php:38,40,41`).
- Query `CismController` memakai query builder binding; whitelist nama tabel di `index/store/update/destroy`.
- Password di-hash (cast `hashed`), `Hash::check` dipakai saat login, `password`/`remember_token` di-hide di model `User`.
- SDS disimpan di disk privat, diunduh via controller; tidak ada `v-html`/`innerHTML` di frontend.
- `APP_DEBUG=false`, port DB tidak dipublish, akses API lewat same-origin proxy `/api`.

---

## 2. Ringkasan temuan

| ID | Severity | Judul | Lokasi utama | CWE |
|---|---|---|---|---|
| F-01 | Critical | SQL Injection pada training report | `TrainingController.php:35` | CWE-89 |
| F-02 | High | Kebocoran `password` hash & `remember_token` di API users | `CismController.php:28,33` | CWE-200/522 |
| F-03 | High | Broken access control pada endpoint Training Lab | `TrainingController.php:13-29`, `routes/api.php:16-24` | CWE-862 |
| F-04 | High | IDOR detail request training | `TrainingController.php:46-51` | CWE-639 |
| F-05 | High | Privilege escalation `/api/users/access` | `TrainingController.php:53-59` | CWE-269 |
| F-06 | Medium | Auth bypass `/api/sessions` (password diabaikan) | `TrainingController.php:68-73` | CWE-287 |
| F-07 | Medium | Race condition/TOCTOU reservasi stok training | `TrainingController.php:90-94` | CWE-362 |
| F-08 | Medium | Upload file tanpa allowlist tipe/kuota/scan | `TrainingController.php:61-66` | CWE-434/400 |
| F-09 | Medium | Workflow approval bypass (tanpa role/status/reservasi) | `TrainingController.php:75-79` | CWE-841/862 |
| F-10 | Medium | Manipulasi stok/material tanpa role & invariant | `TrainingController.php:81-88` | CWE-862/20 |
| F-11 | Medium | Audit logging training tidak persisten | `TrainingController.php:96-113` | CWE-778 |
| F-12 | Medium | Token tanpa expiry, localStorage, user nonaktif tetap aktif | `sanctum.php:50`, `CismController.php:19-20`, `App.vue:7,16` | CWE-613 |
| F-13 | Medium | Secret & kredensial hardcoded | `docker-compose.yml`, `App.vue:7`, `DEMO_ACCOUNTS.md` | CWE-798 |
| F-14 | Medium | Bind `0.0.0.0`, tanpa TLS | `docker-compose.yml:44,22` | CWE-1327/319 |
| F-15 | Low | Tidak ada security headers/CSP | `frontend/nginx.conf`, `backend/docker/apache.conf` | CWE-693 |
| F-16 | Low | Rate limit & anti brute-force terbatas | `routes/api.php:8-9` | CWE-307 |
| F-17 | Low | CSV/formula injection | `CismController.php:45` | CWE-1236 |
| F-18 | Low | Container belum di-hardening | Dockerfile, compose | CWE-250 |
| F-19 | Medium | Endpoint lab terekspos di produksi | `routes/api.php:9-25` | CWE-489 |
| F-20 | Low | Observasi lain (session/cors/audit/self-delete) | tersebar | — |

Distribusi: 1 Critical, 4 High, 8 Medium, 7 Low.

---

## 3. Analisa detail temuan

### F-01 — SQL Injection (Critical)

`backend/app/Http/Controllers/TrainingController.php:35`:

```php
$rows=$this->lab()->select("SELECT id,name,stock FROM (SELECT id,name,stock FROM training_lab WHERE case_key='report') AS demo WHERE name LIKE '%{$search}%'");
```

`search` berasal dari request tervalidasi hanya sebagai string (max 150), lalu diinterpolasi langsung ke SQL. Endpoint `POST /api/reports/inventory/preview` hanya memerlukan login (tanpa role check). Dampak: exfiltrasi tabel `training_lab`/`training_audits`, error-based leak, DoS. Dibatasi role DB `cism_lab` (NOSUPERUSER, hanya DB `cism_training`).

**Perbaikan**: gunakan binding (`where('name','ilike',...)->get()`), escape wildcard, batasi kolom, tambah role check.

### F-02 — Kebocoran hash password di API users (High)

`CismController.php:28`:

```php
$q=DB::table($table)->latest(); ... return $q->paginate(25);
```

Untuk `table=users`, semua kolom dikembalikan termasuk `password`, `remember_token`, `email_verified_at`. Hal sama terjadi di `update` (`:33`) yang mengembalikan `DB::table($table)->find($id)`. Endpoint admin-only, tetapi hash tampil juga di tabel frontend karena kolom pertama ikut dirender. Dampak: offline cracking, token exposure, pelanggaran data minimization.

**Perbaikan**: select kolom eksplisit di semua respons user.

### F-03 — Broken access control endpoint Training Lab (High)

`TrainingController::run` (`:13-29`) hanya `abort_unless(auth()->check(),401)`; semua case lab dapat dipanggil role apa saja (requester/warehouse/admin). Hanya `reset` yang mengecek admin (`:104`). Endpoint rentan: `/suppliers/notes`, `/users/access`, `/requests/approval`, `/materials/update-stock`, `/inventory/reservations`, `/audit-logs/events`, `/documents/check`, `/requests/inspection`.

**Perbaikan**: feature-gate route training (mode lab), tambah role/ownership middleware, audit.

### F-04 — IDOR detail request training (High)

`TrainingController.php:48`: query `where('case_key','request')->where('id',$id)` tanpa `owner_id`. Requester dapat membaca request milik requester lain. **Perbaikan**: filter `owner_id` untuk requester, 404 untuk non-pemilik.

### F-05 — Privilege escalation `/api/users/access` (High)

`TrainingController.php:55-58`: user terautentikasi mana pun bisa set `role` fixture ke `admin` tanpa cek role aktor/audit. Saat ini terbatas pada tabel `training_lab`, tetapi merupakan pola eskalasi langsung jika dipakai di tabel users utama. **Perbaikan**: admin-only, audit before/after, cegah self-demotion/admin terakhir.

### F-06 — Authentication bypass `/api/sessions` (Medium)

`TrainingController.php:68-73`: password nullable dan tidak diverifikasi; cukup email `training@cism.local` untuk `authenticated=true` dan `session='training-session-only'`. String ini bukan token Sanctum sah, sehingga dampak ke endpoint terproteksi terbatas, tetapi merupakan kelemahan autentikasi nyata. **Perbaikan**: verifikasi `password_hash` yang sudah ada di fixture, wajibkan password, throttle, audit.

### F-07 — Race condition reservasi (Medium)

`TrainingController.php:93`: cek `stock - reserved < quantity`, `usleep(250000)`, lalu `increment('reserved')` tanpa transaction/lock. Request paralel dapat melampaui stok. Alur utama CISM (`decide`, `issue`, `movement`) sudah memakai `lockForUpdate`; pertahankan. **Perbaikan**: transaction + lock atau atomic conditional update.

### F-08 — Upload file tidak dibatasi tipe (Medium)

`TrainingController.php:63-65`: hanya `file|max:10240`; semua user bisa upload file apa pun ke `storage/app/private/training-lab` tanpa kuota/scan, nama asli dikembalikan. Risiko: disk exhaustion, malware, stored XSS jika kelak disajikan inline. **Perbaikan**: allowlist MIME/ekstensi, magic bytes, sanitasi/random nama, kuota, `nosniff` + attachment saat download.

### F-09 — Workflow approval bypass (Medium)

`TrainingController.php:78`: set `status=approved` tanpa cek role, tanpa cek status pending, tanpa reservasi stok (fixture stok 4 < quantity 6 tetap lolos). **Perbaikan**: admin-only, lock + cek status, reservasi/validasi stok, audit.

### F-10 — Manipulasi stok/material (Medium)

`TrainingController.php:81-88`: semua user terautentikasi dapat ubah `name`, `stock`, `reserved`; tidak ada invariant `stock >= reserved >= 0`. **Perbaikan**: role warehouse/admin, invariant check, mutasi via movement + audit.

### F-11 — Audit logging tidak persisten (Medium)

`TrainingController.php:96-100`: `logging()` hanya menghitung baris `training_audits` tanpa insert. `reset()` menghapus audit logging. Aksi training lain tidak tercatat. **Perbaikan**: insert audit untuk semua aksi/penolakan, append-only, jangan hapus saat reset.

### F-12 — Lifecycle token/akun lemah (Medium)

`sanctum.php:50` `expiration => null`; token disimpan di `localStorage` (`App.vue:16`); `active` hanya dicek saat login (`CismController.php:19`) sehingga token user nonaktif tetap berlaku; logout hanya revoke token saat ini; tidak ada endpoint ganti password. **Perbaikan**: expiry token, middleware cek `active`, revoke all saat disable/ganti password, HttpOnly cookie/memory storage.

### F-13 — Secret & kredensial hardcoded (Medium)

`APP_KEY`, kredensial DB, password role lab ada di `docker-compose.yml` dan `postgres-init.sql`; kredensial demo di-hardcode di `App.vue:7` dan `DEMO_ACCOUNTS.md`; semua akun demo memakai password yang sama. Sesuai konteks lab lokal, tetapi berbahaya jika dipakai di luar pelatihan. **Perbaikan**: env/secret manager, `APP_KEY` unik, hapus default credential dari bundle, rotasi.

### F-14 — Eksposur jaringan & tanpa TLS (Medium)

`docker-compose.yml:44` bind `0.0.0.0:${CISM_HTTP_PORT:-8888}:80` (working tree), `APP_URL` `http://0.0.0.0:8888`, HTTP plaintext. README menyebut localhost dan port 8081. **Perbaikan**: bind `127.0.0.1`, selaraskan dokumentasi; TLS bila remote.

### F-15 — Security headers/CSP (Low)

nginx/Apache tidak mengirim CSP, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, HSTS. Frontend memuat Google Fonts (`style.css:1`). **Perbaikan**: tambah header + CSP `default-src 'self'`.

### F-16 — Rate limiting (Low)

Hanya `/login` dan `/sessions` throttle `20,1`; tidak ada lockout per akun/backoff; endpoint berat tanpa limit; timing login berbeda untuk email tidak dikenal (tidak `Hash::check`). **Perbaikan**: rate limit per IP+akun, dummy hash, throttle endpoint mahal.

### F-17 — CSV/formula injection (Low)

`CismController.php:45` menulis nilai apa adanya via `fputcsv`; nilai berawalan `=`, `+`, `-`, `@` bisa menjadi formula di spreadsheet. **Perbaikan**: prefix/sanitasi nilai berisiko saat export.

### F-18 — Hardening container (Low)

Tidak ada non-root user eksplisit, capability drop, read-only fs, resource limit, pin image digest. **Perbaikan**: non-root, `cap_drop: ALL`, limit, Trivy scan.

### F-19 — Endpoint lab terekspos di produksi (Medium)

17 route lab di `routes/api.php:9-25` aktif di deployment yang sama; dokumentasi mengklaim tidak ada Practice Lab. Ini memperluas surface F-01..F-11. **Perbaikan**: conditional route loading berdasarkan env/mode training.

### F-20 — Observasi lain (Low)

- Admin dapat menghapus/menonaktifkan diri sendiri atau admin terakhir (`destroy`/`update` users).
- `trusted proxy` belum dikonfigurasi; IP audit bisa dipalsukan via X-Forwarded-For bila di belakang proxy.
- Tidak ada `config/cors.php`; verifikasi default CORS.
- Session driver `database` aktif; pastikan cookie session tidak dipakai untuk auth API.
- Search `index` belum dibatasi panjang eksplisit (report sudah max 120).
- `audit_logs.details` di-`json_encode`; jangan pernah masukkan secret.
- Dependency belum diaudit (`composer audit`, `npm audit`).

---

## 4. Analisa threat modeling (ringkas)

Aset: kredensial/hash password, token sesi, PII user, data persediaan & request, dokumen SDS, audit log, DB `cism` & `cism_training`, volume Docker, host.

Aktor: anonim internet/LAN, requester, warehouse staff, admin, insider, peserta lab, container terkompromi.

Trust boundary: browser↔nginx, nginx↔backend, backend↔PostgreSQL, backend↔storage, network compose, host↔port 8888.

Ancaman utama (STRIDE):
- **Spoofing**: auth bypass `/api/sessions` (F-06), brute-force login (F-16), pencurian token localStorage (F-12).
- **Tampering**: SQLi (F-01), stock/role/approval training (F-05, F-09, F-10), race reservasi (F-07), workflow tampering, CSV injection (F-17).
- **Repudiation**: audit training tidak persisten (F-11), perubahan data tanpa jejak.
- **Information Disclosure**: hash password via API users (F-02), IDOR request (F-04), endpoint training terbuka (F-03/F-19), secret hardcoded (F-13), HTTP plaintext (F-14).
- **Denial of Service**: upload tanpa kuota (F-08), rate limit minim (F-16), query SQLi berat, CSV tanpa batas baris.
- **Elevation of Privilege**: `/api/users/access` (F-05), broken role check training (F-03), akses admin function oleh requester.

Skenario risiko tertinggi:
1. Requester login → panggil `/api/reports/inventory/preview` dengan payload SQLi → baca seluruh isi DB training (F-01 + F-03).
2. Requester memanggil `/api/users/access` → ubah fixture role ke admin; jika pola sama diterapkan ke tabel users = admin takeover (F-05).
3. Admin membuka User Management → respons API memuat hash bcrypt seluruh user yang tampil di tabel (F-02).
4. Dua request paralel ke `/api/inventory/reservations` → reserved melebihi stok (F-07).
5. Token admin dicuri dari localStorage (XSS/ekstensi) → berlaku selamanya tanpa expiry (F-12) dan tanpa security headers (F-15).

---

## 5. Security requirements (ringkas)

Detail lengkap di `security/02_SECURITY_REQUIREMENTS.md`. Fokus P0/P1:
- **SR-AUTH-01/03/04/07**: verifikasi password di semua jalur login; blokir token user nonaktif; token expiry + revoke; rate limit per akun.
- **SR-ACC-01/02/03/04/06**: authorization eksplisit per endpoint; feature-gate route training; requester hanya own request; approval hanya pending + admin + reservasi atomik.
- **SR-DATA-01/02/03/04/05/06**: no raw SQL interpolation; allowlist field respons (tanpa password/remember_token); invariant stok; locking; sanitasi CSV.
- **SR-FILE-01/02/03/04**: allowlist PDF + magic bytes, sanitasi nama, kuota, akses warehouse.
- **SR-LOG-01/02**: audit persisten append-only untuk semua event keamanan.
- **SR-INF-01/02/03/04/05/06**: no hardcoded secret, bind localhost/TLS, security headers, hardening container, DB least privilege, dependency audit.
- **SR-GOV-01/02/03**: threat model review, security test di CI, exit criteria.

---

## 6. Security test plan (ringkas)

Detail lengkap di `security/04_SECURITY_TEST_PLAN.md`. Cakupan:
- **Authorization matrix**: requester/warehouse/admin × semua endpoint CISM & training (harap 403/404 sesuai policy).
- **Injection**: payload SQLi pada `search` report preview, `search` index, login, parameter numerik.
- **Auth/session**: login salah, user nonaktif + token lama, logout, token expiry, brute-force/throttle, auth bypass `/api/sessions`.
- **IDOR/priv escalation**: akses request milik user lain, ubah role/stock/approval oleh role rendah.
- **Concurrency**: request paralel ke reservasi training dan approval/issue utama; cek `reserved <= stock`, tidak ada double issue.
- **Upload**: file non-PDF/executable/HTML, PDF palsu, oversize, kuota, download header.
- **Data exposure**: respons `/api/users`, `/api/users/{id}`, `/api/profile` tidak memuat `password`/`remember_token`.
- **Logging**: setiap aksi tercatat; reset tidak menghapus audit; tidak ada secret di log.
- **Infra/config**: header keamanan, bind port, TLS, `APP_DEBUG=false`, secret scan, `composer audit`/`npm audit`, Trivy image.
- **Regression**: setelah perbaikan F-01..F-05, jalankan seluruh suite.

Exit criteria: tidak ada temuan Critical/High terbuka; seluruh P0 lulus; authorization matrix 100%; race test tidak oversell; bukti scan & test terlampir.

---

## 7. Rekomendasi prioritas

| Urutan | Aksi | Temuan |
|---|---|---|
| 1 | Perbaiki SQLi (parameter binding) dan tambah role check | F-01 |
| 2 | Feature-gate seluruh route Training Lab di luar mode training | F-19, F-03 |
| 3 | Perbaiki IDOR & privilege escalation training | F-04, F-05 |
| 4 | Allowlist kolom respons users (hapus hash/remember_token) | F-02 |
| 5 | Wajibkan verifikasi password di `/api/sessions` | F-06 |
| 6 | Lock/atomic reservasi + invariant stok + role check | F-07, F-09, F-10 |
| 7 | Persistenkan audit log semua aksi | F-11 |
| 8 | Token expiry, cek `active` di middleware, revoke on disable | F-12 |
| 9 | Upload hardening | F-08 |
| 10 | Hapus secret hardcoded, bind localhost, security headers, rate limit, container hardening, dependency audit | F-13..F-18, F-20 |

Catatan: aplikasi dinyatakan hanya untuk pelatihan lokal. Seluruh temuan di atas wajib ditutup sebelum deployment di luar lingkungan lab.
