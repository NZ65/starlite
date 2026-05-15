# Deploy Starlite Hub ke VPS / Armbian

## 1. Install paket dasar

```bash
sudo apt update && sudo apt upgrade -y
sudo apt install nodejs npm git unzip nginx certbot python3-certbot-nginx -y
```

Disarankan Node.js LTS 20+.

## 2. Upload project

```bash
unzip starlite-v9-clean-build.zip
cd starlite-v9-clean-build
npm install --omit=dev
cp .env.example .env
nano .env
```

Isi `DATABASE_URL`, `SUPABASE_URL`, `SUPABASE_SERVICE_KEY`, `SESSION_SECRET`, dan `BASE_URL`.

## 3. Jalankan schema database

Buka Supabase SQL Editor, paste isi `schema.sql`, lalu Run.

## 4. Test app

```bash
node app.js
```

Buka:

```txt
http://IP_SERVER:3000/admin/login
```

## 5. Jalankan dengan PM2

```bash
sudo npm install -g pm2
pm2 start app.js --name starlite
pm2 save
pm2 startup
```

Ikuti command yang ditampilkan oleh `pm2 startup`.

## 6. Nginx reverse proxy

Buat file:

```bash
sudo nano /etc/nginx/sites-available/starlitehub.site
```

Isi:

```nginx
server {
    listen 80;
    server_name starlitehub.site www.starlitehub.site;

    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection 'upgrade';
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_cache_bypass $http_upgrade;
    }
}
```

Aktifkan:

```bash
sudo ln -s /etc/nginx/sites-available/starlitehub.site /etc/nginx/sites-enabled/
sudo nginx -t
sudo systemctl reload nginx
```

## 7. SSL HTTPS

```bash
sudo certbot --nginx -d starlitehub.site -d www.starlitehub.site
```

## 8. Command harian

```bash
pm2 status
pm2 logs starlite
pm2 restart starlite
```
