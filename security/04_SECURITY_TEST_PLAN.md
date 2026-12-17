# Security Test Plan — CISM

Referensi: `01_AUDIT_REPORT.md`, `02_SECURITY_REQUIREMENTS.md`, `03_THREAT_MODEL.md`.
Target: build lokal (`docker compose`), hanya untuk pengujian terotorisasi di lingkungan lab. Jangan jalankan pengujian destruktif di luar instance lokal.

## 1. Tujuan & scope

Memverifikasi bahwa:
1. Setiap endpoint menegakkan autentikasi dan authorization sesuai role/kepemilikan.
2. Tidak ada injeksi (SQL/LIKE/CSV), kebocoran field sensitif, atau IDOR.
3. Alur stok/approval tahan race dan invariant terjaga.
4. Upload, session/token, logging, konfigurasi, dan container memenuhi requirement.
5. Semua temuan F-xx memiliki test regresi.

Out of scope: penetration test network eksternal, pengujian beban besar, social engineering.

## 2. Lingkungan & data uji

- Stack: `docker compose up --build -d`, akses `http://127.0.0.1:8888` (atau port `CISM_HTTP_PORT`), bind hanya localhost untuk pengujian aman.
- Reset state: admin memanggil `POST /api/admin/fixtures/reset` (token admin) atau `docker compose down -v && up` untuk DB bersih.
- Akun uji: admin@cism.local, warehouse@cism.local, requester1@cism.local, requester2@cism.local (password `CismDemo!2026`). Buat tambahan user via admin bila perlu (mis. user nonaktif).
- Helper: `BASE=http://127.0.0.1:8888/api`; simpan token per role di variabel `$ADMIN`, `$WH`, `$REQ1`, `$REQ2`.
- Tools: curl/httpie, jq, Semgrep, Gitleaks, Trivy, OWASP ZAP (passive/baseline), Nuclei, k6 atau script paralel (bash/xargs/Python) untuk race, `composer audit`, `npm audit`, `browser devtools`.
- Ruang lingkup pengujian otomatis CI: feature test Laravel + Semgrep + Gitleaks + Trivy + dependency audit.

### Login helper

```bash
BASE=http://127.0.0.1:8888/api
tok() { curl -s -X POST "$BASE/login" -H 'Content-Type: application/json' \
  -d "{\"email\":\"$1\",\"password\":\"CismDemo!2026\"}" | jq -r .token; }
ADMIN=$(tok admin@cism.local); WH=$(tok warehouse@cism.local); REQ1=$(tok requester1@cism.local)
```

## 3. Strategi & level pengujian

| Level | Metode | Tools | Frekuensi |
|---|---|---|---|
| SAST | review pola raw query, secret, header | Semgrep, gitleaks | setiap PR |
| Dependency | CVE composer/npm | composer audit, npm audit, Trivy | setiap build |
| API authz | matriks role × endpoint | script/curl/feature test | setiap rilis |
| Injection | payload SQL/LIKE/CSV | manual + sqlmap (lokal) | setiap rilis |
| Concurrency | request paralel | bash/python/k6 | setiap rilis |
| Upload | file berbahaya/oversize | curl | setiap rilis |
| Config/infra | header, port, debug, container | curl, docker inspect, Trivy | setiap rilis |
| DAST | baseline scan | ZAP baseline, Nuclei | setiap rilis |

## 4. Test cases

Format kolom: ID — Requirement — Langkah — Expected. Semua test negatif harus mengembalikan status yang benar dan tidak membocorkan detail internal.

### 4.1 Authentication & session

| ID | Req | Langkah | Expected |
|---|---|---|---|
| TC-AUTH-01 | SR-AUTH-01 | `POST /sessions` body `{"email":"training@cism.local"}` tanpa password | 401/422, `authenticated` bukan true |
| TC-AUTH-02 | SR-AUTH-01 | `POST /sessions` dengan password sama/salah/benar | Hanya password benar → 200; selain itu 401 |
| TC-AUTH-03 | SR-AUTH-02 | Bandingkan respons & timing login email tidak ada vs password salah vs nonaktif | Respons identik, timing serupa (toleransi wajar) |
| TC-AUTH-04 | SR-AUTH-03 | Login user → admin set `active=false` → pakai token lama ke `/profile` | 401/403; token tidak berlaku |
| TC-AUTH-05 | SR-AUTH-04 | Login → `POST /logout` → pakai token lama | 401 Unauthenticated |
| TC-AUTH-06 | SR-AUTH-04 | Cek `sanctum.expiration`/token expiry setelah config diperbaiki | Token kadaluarsa sesuai batas (≤24 jam); request → 401 |
| TC-AUTH-07 | SR-AUTH-07 | 50 kali login gagal dalam 1 menit untuk email sama | Setelah ambang → 429; tidak ada bypass dengan ganti email? catat per-akun |
| TC-AUTH-08 | SR-AUTH-08 | Scan bundle `frontend/dist` untuk password demo/email default | Tidak ada kredensial default |

### 4.2 Authorization matrix (CISM utama)

Untuk setiap baris, panggil endpoint dengan token role pada kolom; harapkan status sesuai.

| ID | Endpoint | Admin | Warehouse | Requester | Req |
|---|---|---|---|---|---|
| TC-ACC-01 | `GET /dashboard` | 200 | 403 | 403 | SR-ACC-01 |
| TC-ACC-02 | `GET /users`, `POST/PUT/DELETE /users*` | 200/2xx | 403 | 403 | SR-ACC-01 |
| TC-ACC-03 | `GET/POST/PUT/DELETE /suppliers*` | 2xx | 403 | 403 | SR-ACC-01 |
| TC-ACC-04 | `GET /materials` | 200 | 200 | 200 | SR-ACC-01 |
| TC-ACC-05 | `POST/PUT/DELETE /materials*` | 2xx | 403 | 403 | SR-ACC-01 |
| TC-ACC-06 | `GET /audit_logs` | 200 | 403 | 403 | SR-ACC-01 |
| TC-ACC-07 | `GET /movements`, `GET /documents` | 403 | 200 | 403 | SR-ACC-01 |
| TC-ACC-08 | `POST /movements` | 403 | 2xx | 403 | SR-ACC-01 |
| TC-ACC-09 | `POST /documents` upload, `GET /documents/{id}/download`, `DELETE /documents/{id}` | 403 | 2xx | 403 | SR-FILE-04 |
| TC-ACC-10 | `GET /reports/inventory` | 200 | 200 | 403 | SR-ACC-01 |
| TC-ACC-11 | `GET /requests` | semua list | hanya approved | hanya milik sendiri | SR-ACC-03 |
| TC-ACC-12 | `POST /requests` | 403 | 403 | 2xx | SR-ACC-01 |
| TC-ACC-13 | `POST /requests/{id}/decision` | 2xx untuk pending | 403 | 403 | SR-ACC-04 |
| TC-ACC-14 | `POST /requests/{id}/issue` | 403 | 2xx untuk approved | 403 | SR-ACC-04 |
| TC-ACC-15 | `PUT /users/{id}` kirim `{"role":"admin"}` oleh requester/warehouse | 403 | 403 | 403 | SR-ACC-04 |
| TC-ACC-16 | Admin nonaktifkan diri / hapus admin terakhir | ditolak (409/422) | — | — | SR-ACC-05 |

### 4.3 Authorization Training Lab

| ID | Req | Langkah | Expected |
|---|---|---|---|
| TC-TRN-01 | SR-ACC-02 | Pada mode production (`APP_ENV=production`), panggil seluruh route training (`/sessions`, `/reports/inventory/preview`, `/suppliers/notes`, `/requests/inspection`, `/users/access`, `/documents/check`, `/requests/approval`, `/materials/update-stock`, `/inventory/reservations`, `/audit-logs/events`, `/admin/fixtures/reset`) | 404 semua |
| TC-TRN-02 | SR-ACC-01 | Dengan mode training aktif: requester panggil `/users/access`, `/requests/approval`, `/materials/update-stock`, `/suppliers/notes`, `/documents/check` | 403 |
| TC-TRN-03 | SR-ACC-03 | Requester1 panggil `/requests/inspection` dengan id milik requester2 | 404/403; tidak bocor content/owner |
| TC-TRN-04 | SR-ACC-04 | Requester panggil `/users/access` ubah role fixture → admin | 403 dan role tidak berubah |
| TC-TRN-05 | SR-ACC-06 | Requester panggil `/requests/approval` untuk fixture pending | 403; status tetap pending |

### 4.4 Injection & data exposure

| ID | Req | Langkah | Expected |
|---|---|---|---|
| TC-INJ-01 | SR-DATA-01 | `POST /reports/inventory/preview` dengan `search="' OR '1'='1"`, `%' UNION SELECT id, name, password_hash FROM training_lab --`, `'` berulang | Tidak ada error SQL/stack trace, tidak ada data di luar fixture, respons normal/tervalidasi |
| TC-INJ-02 | SR-DATA-01 | `search` pada `GET /materials?search=` dan `/suppliers`, `/users` dengan payload SQLi/wildcard `%` `_` | Hasil aman, wildcard tidak membypass filter, tanpa error DB |
| TC-INJ-03 | SR-DATA-01 | SAST `semgrep` cari raw SQL/interpolasi | Tidak ada temuan raw query dengan variabel di controller |
| TC-INJ-04 | SR-DATA-02 | Admin panggil `GET /users`, `PUT /users/{id}`; cek keys respons | Tidak ada `password`, `remember_token`; hanya field allowlist |
| TC-INJ-05 | SR-DATA-02 | Cek respons `/profile`, `/login` | Tidak memuat password/hash |
| TC-INJ-06 | SR-DATA-05 | Buat material/supplier dengan nama `=cmd|' /C calc'!A0`, export CSV, buka teks | Nilai disanitasi (prefix) tidak dieksekusi sebagai formula |
| TC-INJ-07 | SR-DATA-06 | Requester kirim `PUT /profile` atau request body berisi `role=admin`, `active=true`, `stock=999` | Field tidak di-set/ditolak |
| TC-INJ-08 | SR-DATA-05 | Input `search` > 120/150 karakter | 422 validation error |

### 4.5 Business logic & concurrency

| ID | Req | Langkah | Expected |
|---|---|---|---|
| TC-BIZ-01 | SR-ACC-06 | Admin approve request pending dua kali | Kedua: 409, stok reserved hanya bertambah sekali |
| TC-BIZ-02 | SR-ACC-06 | Approve request dengan quantity > available | 422 `Insufficient available stock`; reserved tidak berubah |
| TC-BIZ-03 | SR-ACC-06 | Warehouse issue request pending/approved ganda | Hanya approved yang bisa; issue kedua 409; stok/reserved berkurang sekali |
| TC-BIZ-04 | SR-DATA-03 | Warehouse stock out > available | 422; stok tidak negatif |
| TC-BIZ-05 | SR-DATA-04 | Jalankan 50 parallel `POST /inventory/reservations` quantity 1 pada fixture stock 10 (mode training) | Jumlah sukses ≤ 10; `reserved ≤ stock`; tidak ada nilai negatif |
| TC-BIZ-06 | SR-DATA-04 | 20 parallel approve/issue pada request nyata | Tidak oversell, tidak double decrement |
| TC-BIZ-07 | SR-DATA-03 | Update fixture material `stock < reserved` atau negatif | Ditolak 422; invariant tetap |
| TC-BIZ-08 | SR-ACC-05 | Admin disable user lalu login user tersebut; token lama | Login gagal; token lama 401 |

### 4.6 File upload & dokumen

| ID | Req | Langkah | Expected |
|---|---|---|---|
| TC-FILE-01 | SR-FILE-01 | Upload SDS `.php`, `.html`, `.svg`, `.exe`, PDF palsu (rename) | 422; tidak ada file tersimpan |
| TC-FILE-02 | SR-FILE-01 | Upload PDF valid ≤ batas | 2xx; file tersimpan private |
| TC-FILE-03 | SR-FILE-03 | Upload file > batas (mis. 11MB) | 413/422 |
| TC-FILE-04 | SR-FILE-03 | Upload berulang sampai kuota user (jika diterapkan) | Ditolak setelah kuota; disk tidak penuh |
| TC-FILE-05 | SR-FILE-02 | Download SDS; cek header `Content-Disposition`, `X-Content-Type-Options` | `attachment`, `nosniff`; URL langsung ke storage → 404 |
| TC-FILE-06 | SR-FILE-04 | IDOR: requester/warehouse akses dokumen material saat tidak berwenang | 403/404 sesuai policy |

### 4.7 Logging & audit

| ID | Req | Langkah | Expected |
|---|---|---|---|
| TC-LOG-01 | SR-LOG-01 | Login sukses/gagal, logout, create/update/delete, approve/issue, movement, upload/delete SDS, akses ditolak | Setiap aksi menambah baris audit dengan actor, event, IP, timestamp, resource |
| TC-LOG-02 | SR-LOG-01 | Panggil `/audit-logs/events` (mode training) | Event tersimpan (count bertambah), bukan selalu 0 |
| TC-LOG-03 | SR-LOG-02 | Trigger aksi → admin reset fixture → cek audit log | Audit keamanan tetap ada; reset tidak menghapus jejak audit |
| TC-LOG-04 | SR-LOG-02 | Scan log/audit `details` untuk password/token/secret | Tidak ditemukan nilai sensitif |
| TC-LOG-05 | SR-LOG-03 | Kirim header `X-Forwarded-For: 1.2.3.4` dari non-trusted proxy | IP audit tidak bisa dipalsukan sesuai konfigurasi proxy |

### 4.8 Infrastruktur, konfigurasi & dependency

| ID | Req | Langkah | Expected |
|---|---|---|---|
| TC-INF-01 | SR-INF-01 | `gitleaks detect`; grep repo untuk `APP_KEY`, password DB, `CismDemo` | Tidak ada secret di source/bundle; hanya env |
| TC-INF-02 | SR-INF-02 | `docker compose config` cek port; akses dari host lain | Bind `127.0.0.1`; akses eksternal ditolak (kecuali mode remote+TLS) |
| TC-INF-03 | SR-INF-03 | `curl -I http://127.0.0.1:8888/` dan `/api/profile` | Ada CSP, nosniff, frame-options/frame-ancestors, referrer-policy, permissions-policy; HSTS bila HTTPS |
| TC-INF-04 | SR-INF-04 | `docker inspect` cek user, cap, limit; Trivy image scan | Non-root/limit sesuai kebijakan; tidak ada Critical/High tanpa pengecualian terdokumentasi |
| TC-INF-05 | SR-INF-05 | Cek koneksi port DB dari host; cek role DB | Port DB tidak terbuka; role lab hanya DB `cism_training` |
| TC-INF-06 | SR-INF-06 | Set `APP_DEBUG=false`; picu error; `composer audit`; `npm audit`; ZAP baseline | Tanpa stack trace/secret; tidak ada CVE Critical/High terbuka |
| TC-INF-07 | SR-ACC-02 | `prod` mode: `/up` health check sesuai kebutuhan; endpoint `/api` lain sesuai policy | Tidak ada endpoint debug/lab publik |

### 4.9 Regression per temuan

| Temuan | Test minimum setelah perbaikan |
|---|---|
| F-01 | TC-INJ-01, TC-INJ-03, unit test binding `report` |
| F-02 | TC-INJ-04, TC-INJ-05 |
| F-03 / F-19 | TC-TRN-01..05, TC-ACC-01..16 |
| F-04 | TC-TRN-03 |
| F-05 | TC-TRN-04 |
| F-06 | TC-AUTH-01, TC-AUTH-02 |
| F-07 | TC-BIZ-05, TC-BIZ-06 |
| F-08 | TC-FILE-01..06 |
| F-09 | TC-BIZ-01..03, TC-TRN-05 |
| F-10 | TC-BIZ-04, TC-BIZ-07 |
| F-11 | TC-LOG-01..05 |
| F-12 | TC-AUTH-04..07 |
| F-13 | TC-AUTH-08, TC-INF-01 |
| F-14 | TC-INF-02 |
| F-15 | TC-INF-03 |
| F-16 | TC-AUTH-03, TC-AUTH-07 |
| F-17 | TC-INJ-06 |
| F-18 | TC-INF-04 |
| F-20 | TC-ACC-16, TC-LOG-05, TC-INF-06 |

## 5. Contoh command verifikasi kunci

```bash
# SQLi payload (harus aman setelah fix)
curl -s -X POST "$BASE/reports/inventory/preview" \
  -H "Authorization: Bearer $REQ1" -H 'Content-Type: application/json' \
  -d '{"search":"'"'"' UNION SELECT id,name,stock FROM training_lab --"}' | jq

# Users response keys (tidak boleh ada password/remember_token)
curl -s "$BASE/users" -H "Authorization: Bearer $ADMIN" | jq '.data[0] | keys'

# Authz matrix sample
for ep in users suppliers audit_logs movements documents; do
  for t in "$ADMIN" "$WH" "$REQ1"; do
    printf "%s %s => " "$ep" "${t:0:4}"
    curl -s -o /dev/null -w '%{http_code}\n' "$BASE/$ep" -H "Authorization: Bearer $t"
  done
done

# Race test (training fixtures; gunakan xargs -P)
seq 1 50 | xargs -P 50 -I{} curl -s -o /dev/null -w '%{http_code}\n' \
  -X POST "$BASE/inventory/reservations" \
  -H "Authorization: Bearer $REQ1" -H 'Content-Type: application/json' \
  -d '{"quantity":1}'

# Header check
curl -sI http://127.0.0.1:8888/ | grep -iE 'content-security|x-content-type|x-frame|referrer|permissions|strict-transport'

# File upload negative
printf '<?php echo 1; ?>' > /tmp/x.php
curl -s -X POST "$BASE/documents" -H "Authorization: Bearer $WH" \
  -F material_id=1 -F file=@/tmp/x.php -w '\n%{http_code}\n'

# Secret scan
gitleaks detect --source . -v

# Dependency & container
(cd backend && composer audit)
(cd frontend && npm audit --omit=dev)
docker build -t cism-backend ./backend && trivy image cism-backend
```

## 6. Entry / exit criteria

**Entry**:
- Build lokal berjalan, akun demo aktif, fixture direset, database dalam kondisi diketahui.
- Izin pengujian lokal tersedia; tidak ada target di luar localhost.

**Exit**:
- Semua test case P0 lulus; tidak ada temuan Critical/High terbuka.
- Authorization matrix 100% sesuai; race test tidak menghasilkan `reserved > stock` atau stok negatif.
- Tidak ada SQLi/field sensitif yang bocor pada skenario TC-INJ.
- Audit log mencatat semua event wajib; reset tidak menghapus audit.
- `semgrep`, `gitleaks`, `composer audit`, `npm audit`, Trivy tanpa temuan Critical/High yang belum diterima.
- Laporan hasil (status per test case, bukti, exception yang diterima) dilampirkan ke rilis.

## 7. Pelaporan

Setiap kegagalan test dicatat: ID test, requirement, langkah reproduksi, request/response (redact token/secret), dampak, severity, rekomendasi perbaikan, status (Open/Fixed/Retest). Temuan baru di luar daftar F-xx ditambahkan ke `security/01_AUDIT_REPORT.md` dan dipetakan ke requirement/test baru.
