# CISM

**Chemical Inventory Management System** adalah aplikasi pelatihan untuk mengelola bahan kimia, persediaan, dan permintaan bahan. Aplikasi memakai Laravel REST API, Vue 3, TypeScript, PostgreSQL, dan Docker Compose.

## Menjalankan aplikasi

1. Pastikan Docker dan Docker Compose tersedia.
2. Salin `.env.example` ke `.env`, lalu isi `APP_KEY` (mis. `base64:` + 32 byte acak base64), `DB_PASSWORD`, dan `LAB_DB_PASSWORD` dengan nilai unik. `TRAINING_LAB_ENABLED` default `false`.
3. Dari folder proyek, jalankan:

   ```bash
   sudo docker compose up --build -d
   ```

4. Buka <http://127.0.0.1:8081>.

Backend menjalankan migrasi dan seeder demo saat mulai. Port web hanya terikat ke localhost. Ubah port dengan variabel `CISM_HTTP_PORT`, misalnya `CISM_HTTP_PORT=8082 sudo docker compose up --build -d`. Jangan gunakan nilai `APP_KEY`/password dari repo atau contoh di luar lingkungan pelatihan lokal.

Gunakan akun pelatihan di [DEMO_ACCOUNTS.md](DEMO_ACCOUNTS.md). Untuk panduan peserta, baca [STUDENT_GUIDE.md](STUDENT_GUIDE.md). Deskripsi fitur, role, dan tanggung jawab ada di [documentation.md](documentation.md). 
## Menghentikan dan menjalankan kembali

Hentikan container tanpa menghapus data:

```bash
sudo docker compose stop
```

Jalankan kembali container yang sudah ada:

```bash
sudo docker compose start
```

Hapus container dan volume database beserta seluruh data lokal:

```bash
sudo docker compose down -v
```

## Cakupan aplikasi

Fitur meliputi autentikasi dan profil, dashboard, pengelolaan pengguna/pemasok/bahan, permintaan dan persetujuan, mutasi stok, penerbitan bahan, dokumen SDS PDF, ekspor CSV, dan audit log.

Ini aplikasi demo lokal. Ganti kredensial demo dan kunci aplikasi sebelum menggunakannya di luar lingkungan pelatihan.
# lab-cism
