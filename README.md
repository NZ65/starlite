# Starlite Hub — Clean Build v9

Clean build sebelum deploy ke VPS/Armbian.

Build ini merapikan paket Starlite dari versi v8.2 UI agar lebih siap deploy:

- File lama/migration lama yang tidak dipakai dibuang.
- Schema database disatukan menjadi `schema.sql`.
- `.env.example` disediakan sebagai template.
- `app.js` sudah `trust proxy` untuk Cloudflare Tunnel / Nginx reverse proxy.
- `db.js` mendukung `DATABASE_URL` Supabase tanpa `sslmode` untuk Termux/VPS.
- UI dashboard admin tetap clean: sambutan, card statistik, notifikasi, dan sidebar scroll.

## Struktur penting

```txt
app.js              # Express app utama
db.js               # PostgreSQL/Supabase connection
schema.sql          # Schema fresh install
views/              # EJS UI
public/             # PWA assets
.env.example        # Template environment
DEPLOY.md           # Panduan deploy VPS/Armbian
TERMUX.md           # Panduan test via Termux + Cloudflare Tunnel
CLEAN_BUILD_NOTES.md
```

## Install cepat

```bash
npm install
cp .env.example .env
nano .env
node app.js
```

Buka:

```txt
http://localhost:3000/admin/login
```

Login default setelah schema dijalankan:

```txt
Username: admin
Password: admin123
```

Segera ganti password setelah login.

## Database

Untuk database baru, buka Supabase SQL Editor lalu jalankan isi file:

```txt
schema.sql
```

## Catatan Supabase DATABASE_URL

Untuk menghindari error `SELF_SIGNED_CERT_IN_CHAIN` di Termux, gunakan format tanpa `sslmode`:

```env
DATABASE_URL=postgresql://postgres.xxxxx:PASSWORD@aws-0-ap-southeast-1.pooler.supabase.com:6543/postgres
```

Jangan pakai:

```txt
?sslmode=require
?sslmode=verify-full
```

## Environment

File `.env.example` sudah dilengkapi template penuh. Setelah unzip:

```bash
cp .env.example .env
nano .env
```

Catatan detail ada di `ENV_NOTES.md`. Untuk Termux + Supabase, gunakan `DATABASE_URL` tanpa `?sslmode=require` agar tidak muncul error `SELF_SIGNED_CERT_IN_CHAIN`.
