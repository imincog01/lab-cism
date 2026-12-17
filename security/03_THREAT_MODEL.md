# Threat Model — CISM

Metodologi: asset-centric + STRIDE, selaras OWASP Threat Modeling Playbook.
Referensi temuan: `01_AUDIT_REPORT.md` (F-xx), requirement: `02_SECURITY_REQUIREMENTS.md`.

## 1. Scope & konteks

Sistem: CISM (Chemical Inventory Management System), single warehouse, deployment Docker Compose lokal.
Komponen: SPA Vue (`frontend`), nginx reverse proxy, Laravel API (`backend`), PostgreSQL `cism`, PostgreSQL `cism_training`, storage privat (`storage/app/private`), volume `pgdata`/`sdsdata`.

Di luar scope: host OS, network fisik, identitas pengguna di luar aplikasi, integrasi SSO/email (tidak ada).

## 2. Aset

| ID | Aset | Sensitivitas | Lokasi |
|---|---|---|---|
| A1 | Kredensial login & hash password | Tinggi | `users.password` (bcrypt), form login, `App.vue` default |
| A2 | Token sesi Sanctum | Tinggi | `personal_access_tokens`, localStorage browser |
| A3 | PII user (nama, email, role, status) | Sedang | tabel `users` |
| A4 | Data persediaan (stok, reserved, harga tidak ada) | Tinggi (integritas) | `materials`, `movements` |
| A5 | Permintaan bahan & approval | Sedang | `material_requests` |
| A6 | Dokumen SDS PDF | Sedang | disk privat + metadata `documents` |
| A7 | Audit log | Sedang | `audit_logs` |
| A8 | Fixture Training Lab | Rendah–Sedang | DB `cism_training` (`training_lab`, `training_audits`) |
| A9 | Secret infrastruktur (APP_KEY, kredensial DB) | Tinggi | `docker-compose.yml`, env container |
| A10 | Volume Docker & host | Tinggi | `pgdata`, `sdsdata` |
| A11 | Upload file training | Rendah | disk privat `training-lab` |

## 3. Aktor & trust level

| Aktor | Trust | Kemampuan |
|---|---|---|
| Anonim (internet/LAN) | Tidak dipercaya | Akses port 8888, `/api/login`, `/api/sessions`, `/up` |
| Requester | Rendah | Login, lihat materials, buat/lihat request sendiri |
| Warehouse Staff | Sedang | Stok in/out, issue approved, SDS, reports |
| Admin | Tinggi | Kelola user/supplier/material, approve/reject, audit, reset fixture |
| Peserta training | Rendah | Akun demo, akses UI CISM, dapat memanggil API langsung |
| Insider / token dicuri | Tinggi (menyamar) | Aksi sesuai role korban |
| Container terkompromi | Tinggi | Akses network internal, DB, storage |

## 4. Trust boundary & data flow

```
[Browser] --(TB1 HTTP :8888)--> [nginx] --(TB2 /api proxy)--> [Laravel backend]
                                     |                              |
                                     | static SPA                   +--(TB3 SQL)--> [DB cism]
                                     |                              +--(TB4 SQL)--> [DB cism_training]
                                     |                              +--(TB5 file)--> [storage privat]
                                                                     |
[Admin/Requester/Warehouse] adalah aktor di sisi browser (TB0)
Host ↔ container: port publish 0.0.0.0:8888 (TB6)
```

| Boundary | Melewati | Risiko utama |
|---|---|---|
| TB0 User ↔ Browser | input, token localStorage | XSS, session theft, CSRF (rendah, bearer token) |
| TB1 Browser ↔ nginx | HTTP plaintext, kredensial/token | sniffing, MITM, tanpa TLS |
| TB2 nginx ↔ backend | HTTP internal, header Authorization | spoofing header, tidak ada mTLS (network internal) |
| TB3/TB4 backend ↔ DB | kredensial DB | SQLi, least privilege, blast radius |
| TB5 backend ↔ storage | upload/download file | malicious file, path traversal, disk DoS |
| TB6 host ↔ port 8888 | publik bila bind 0.0.0.0 | akses jaringan, brute-force |

## 5. STRIDE per komponen

### 5.1 Autentikasi & sesi

| STRIDE | Ancaman | Temuan | Mitigasi (requirement) |
|---|---|---|---|
| Spoofing | Login tanpa verifikasi password di `/api/sessions` | F-06 | SR-AUTH-01 |
| Spoofing | Brute-force/credential stuffing, password demo bersama | F-13, F-16 | SR-AUTH-06, SR-AUTH-07 |
| Spoofing | Token dicuri dari localStorage; token tanpa expiry | F-12 | SR-AUTH-04, SR-AUTH-05 |
| Spoofing | User nonaktif tetap memakai token lama | F-12 | SR-AUTH-03 |
| Repudiation | Login gagal/sukses training tidak diaudit penuh | F-11 | SR-LOG-01 |

### 5.2 Authorization & alur bisnis

| STRIDE | Ancaman | Temuan | Mitigasi |
|---|---|---|---|
| Elevation | Requester memanggil endpoint admin/training | F-03, F-05 | SR-ACC-01, SR-ACC-02, SR-ACC-04 |
| Information disclosure | Requester membaca request user lain (IDOR) | F-04 | SR-ACC-03, SR-ACC-07 |
| Tampering | Approve tanpa status pending/reservasi stok | F-09 | SR-ACC-06 |
| Tampering | Ubah stok/reserved langsung tanpa invariant | F-10 | SR-ACC-04, SR-DATA-03 |
| Tampering | Race reservasi → oversell | F-07 | SR-DATA-04 |
| Elevation | Admin menghapus/menonaktifkan diri atau admin terakhir | F-20 | SR-ACC-05 |

### 5.3 Data & API

| STRIDE | Ancaman | Temuan | Mitigasi |
|---|---|---|---|
| Tampering/Disclosure | SQL injection report training | F-01 | SR-DATA-01 |
| Disclosure | Respons users memuat hash password & remember_token | F-02 | SR-DATA-02 |
| Tampering | Mass assignment role/active | — (validasi ada) | SR-DATA-06 |
| Tampering | CSV formula injection | F-17 | SR-DATA-05 |
| DoS | Report CSV tanpa batas/pagination, query berat | F-16, F-20 | SR-AUTH-07, SR-DATA-05 |

### 5.4 File & dokumen

| STRIDE | Ancaman | Temuan | Mitigasi |
|---|---|---|---|
| Tampering | Upload executable/HTML/SVG, PDF palsu | F-08 | SR-FILE-01 |
| DoS | Upload berulang memenuhi disk | F-08 | SR-FILE-03 |
| Disclosure | Akses/download SDS oleh role salah / IDOR | — (cek role ada) | SR-FILE-04 |
| Tampering | Nama file berbahaya / path traversal | F-08 | SR-FILE-02 |

### 5.5 Logging & monitoring

| STRIDE | Ancaman | Temuan | Mitigasi |
|---|---|---|---|
| Repudiation | Aksi training tidak tercatat, event tidak disimpan | F-11 | SR-LOG-01, SR-LOG-02 |
| Repudiation | Audit dihapus saat reset | F-11 | SR-LOG-02 |
| Disclosure | Log memuat secret/PII berlebih | F-20 | SR-LOG-02, SR-LOG-03 |
| Spoofing | IP audit dipalsukan via X-Forwarded-For | F-20 | SR-LOG-03 |

### 5.6 Infrastruktur & deployment

| STRIDE | Ancaman | Temuan | Mitigasi |
|---|---|---|---|
| Disclosure | Secret/APP_KEY/DB password hardcoded | F-13 | SR-INF-01, SR-INF-05 |
| Disclosure | HTTP plaintext, bind 0.0.0.0 | F-14 | SR-INF-02 |
| Tampering | Tanpa security headers/CSP, suplai font eksternal | F-15 | SR-INF-03 |
| Elevation | Container root, tanpa limit/cap drop | F-18 | SR-INF-04 |
| Tampering | Endpoint training aktif di produksi | F-19 | SR-ACC-02 |
| Disclosure | Dependency CVE belum diaudit | F-20 | SR-INF-06 |

## 6. Abuse cases / attack tree

### AC-1 SQLi → data exfiltration
Requester login (akun demo) → panggil `POST /api/reports/inventory/preview` → payload `search=' UNION SELECT ... --` → dump DB training. Kontrol: SR-DATA-01, SR-ACC-02.

### AC-2 Privilege escalation
Requester login → `POST /api/users/access {id: <fixture privilege>, role:'admin'}` → role fixture berubah admin. Jika pola sama ada di tabel users utama → admin takeover. Kontrol: SR-ACC-01/04.

### AC-3 Session hijack
Admin login → token di localStorage → XSS/ekstensi jahat membaca token → API dipanggil dengan token tanpa expiry meski user kemudian dinonaktifkan. Kontrol: SR-AUTH-03/04/05, SR-INF-03.

### AC-4 Oversell inventory
Dua request paralel `POST /api/inventory/reservations` dengan quantity valid → lolos cek bersamaan → reserved > stock. Kontrol: SR-DATA-04, SR-ACC-06.

### AC-5 Malicious upload / disk DoS
User login → upload file 10MB berulang ke `/api/documents/check` → disk penuh / file berbahaya tersimpan. Kontrol: SR-FILE-01/03.

### AC-6 Audit evasion
User melakukan perubahan role/stok lalu `admin` reset fixture; bila audit di training dihapus, jejak hilang. Kontrol: SR-LOG-01/02.

## 7. Risk assessment

Skala likelihood (L) dan impact (I): 1–5, risk = L×I.

| Risiko | L | I | Risk | Level |
|---|---|---|---|---|
| SQLi DB training (F-01) | 4 | 4 | 16 | Critical |
| Kebocoran hash password (F-02) | 3 | 4 | 12 | High |
| Broken access control training (F-03) | 4 | 3 | 12 | High |
| IDOR request (F-04) | 4 | 3 | 12 | High |
| Privilege escalation (F-05) | 3 | 4 | 12 | High |
| Session/token tanpa expiry (F-12) | 3 | 4 | 12 | High |
| Race reservasi (F-07) | 3 | 3 | 9 | Medium |
| Upload tanpa validasi (F-08) | 3 | 3 | 9 | Medium |
| Workflow approval bypass (F-09) | 3 | 3 | 9 | Medium |
| Stock tamper (F-10) | 3 | 3 | 9 | Medium |
| Audit tidak persisten (F-11) | 3 | 3 | 9 | Medium |
| Secret hardcoded (F-13) | 2 | 4 | 8 | Medium |
| Auth bypass `/sessions` (F-06) | 3 | 2 | 6 | Medium |
| Network/TLS (F-14) | 2 | 3 | 6 | Medium |
| Endpoint lab exposed (F-19) | 2 | 3 | 6 | Medium |
| Headers/CSP (F-15) | 2 | 2 | 4 | Low |
| Rate limit (F-16) | 2 | 2 | 4 | Low |
| CSV injection (F-17) | 2 | 2 | 4 | Low |
| Container hardening (F-18) | 1 | 3 | 3 | Low |

Risk acceptance: sebagai aplikasi pelatihan lokal, risiko F-13/F-14 dapat diterima sementara hanya bila bind localhost dan lingkungan terisolasi; seluruh P0/P1 wajib ditutup sebelum penggunaan di luar lab.
