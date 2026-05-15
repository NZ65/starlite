# Test Starlite Hub di Termux + Cloudflare Tunnel

## Install paket

```bash
pkg update && pkg upgrade -y
pkg install nodejs-lts unzip nano cloudflared -y
termux-setup-storage
```

## Jalankan app

```bash
unzip starlite-v9-clean-build.zip
cd starlite-v9-clean-build
npm install
cp .env.example .env
nano .env
node app.js
```

Test lokal:

```txt
http://localhost:3000/admin/login
```

## Cloudflare Tunnel

Di Cloudflare Zero Trust buat tunnel, lalu jalankan command token:

```bash
cloudflared tunnel run --token TOKEN_DARI_CLOUDFLARE
```

Public hostname:

```txt
starlitehub.site     -> HTTP -> localhost:3000
www.starlitehub.site -> HTTP -> localhost:3000
```

## Supaya Termux tidak tidur

```bash
termux-wake-lock
```

Matikan battery optimization untuk Termux di pengaturan Android.
