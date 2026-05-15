-- ==========================================================
-- STARLITE v8.1 — PROJECT, INSTALLATION, HELPDESK & WAREHOUSE SCHEMA
-- Fresh install: Supabase SQL Editor → paste semua isi file ini → Run without RLS
-- Tema: Starlite Project Installation, Helpdesk, Warehouse & Notification System
-- ==========================================================

-- RESET OPSIONAL: aktifkan kalau database benar-benar ingin dibersihkan ulang.
-- DROP TABLE IF EXISTS user_sessions CASCADE;
-- DROP TABLE IF EXISTS notifikasi_log CASCADE;
-- DROP TABLE IF EXISTS tiket_komentar CASCADE;
-- DROP TABLE IF EXISTS tiket_log CASCADE;
-- DROP TABLE IF EXISTS lampiran_tiket CASCADE;
-- DROP TABLE IF EXISTS pengaduan CASCADE;
-- DROP TABLE IF EXISTS pelanggan CASCADE;
-- DROP TABLE IF EXISTS tiket_template CASCADE;
-- DROP TABLE IF EXISTS inventory_attachments CASCADE;
-- DROP TABLE IF EXISTS inventory_movements CASCADE;
-- DROP TABLE IF EXISTS inventory_items CASCADE;
-- DROP TABLE IF EXISTS users CASCADE;

CREATE SEQUENCE IF NOT EXISTS starlite_prospect_seq;
CREATE SEQUENCE IF NOT EXISTS starlite_customer_seq;
CREATE SEQUENCE IF NOT EXISTS starlite_work_order_seq;

CREATE TABLE IF NOT EXISTS users (
    id               SERIAL PRIMARY KEY,
    username         VARCHAR(50) UNIQUE NOT NULL,
    password         TEXT NOT NULL,
    nama             TEXT,
    role             VARCHAR(30) DEFAULT 'helpdesk' CHECK (role IN ('superadmin','administrator','sales','warehouse','helpdesk','teknisi','viewer')),
    email            TEXT,
    no_hp            VARCHAR(30),
    telegram_chat_id TEXT,
    area             TEXT,
    foto_profile_path TEXT,
    foto_profile_name TEXT,
    registration_status TEXT DEFAULT 'approved',
    aktif            BOOLEAN DEFAULT TRUE,
    created_at       TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS pelanggan (
    id_vryx            VARCHAR(40) PRIMARY KEY, -- ID internal permanen: PROS-000001 / CUST-000001
    id_pelanggan_starlite VARCHAR(30),          -- ID resmi Starlite boleh kosong saat aktivasi awal
    nama               TEXT NOT NULL,
    no_hp              VARCHAR(30),
    email              TEXT,
    alamat             TEXT,
    patokan            TEXT,
    maps_url           TEXT,
    latitude           NUMERIC(11,8),
    longitude          NUMERIC(11,8),
    paket_layanan      TEXT DEFAULT '200 Mbps',
    harga_bulanan      NUMERIC(12,2) DEFAULT 100000,
    status_pelanggan   VARCHAR(20) DEFAULT 'aktif' CHECK (status_pelanggan IN ('aktif','nonaktif','suspend','calon')),
    foto_rumah_path    TEXT,
    foto_rumah_name    TEXT,
    foto_ktp_path      TEXT,
    foto_ktp_name      TEXT,
    created_by         VARCHAR(50),
    tanggal_daftar     TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS pengaduan (
    id               SERIAL PRIMARY KEY,
    kode_tiket       VARCHAR(30) UNIQUE,
    id_vryx          VARCHAR(40) REFERENCES pelanggan(id_vryx) ON DELETE CASCADE,
    kategori         VARCHAR(50) DEFAULT 'Gangguan Internet',
    keluhan          TEXT NOT NULL,
    status           VARCHAR(30) DEFAULT 'Pending' CHECK (status IN ('Pending','Proses','Dalam Perjalanan','On Site','Eskalasi','Selesai','Dibatalkan')),
    prioritas        VARCHAR(20) DEFAULT 'Medium' CHECK (prioritas IN ('Low','Medium','High','Critical')),
    channel          VARCHAR(20) DEFAULT 'pelanggan' CHECK (channel IN ('pelanggan','helpdesk','admin','teknisi')),
    sla_deadline     TIMESTAMP DEFAULT (NOW() + INTERVAL '3 days'),
    assigned_to      VARCHAR(50),
    created_by       VARCHAR(50),
    attachment_url   TEXT,
    attachment_name  TEXT,
    attachment_path  TEXT,
    resolved_at      TIMESTAMP,
    closed_at        TIMESTAMP,
    tanggal          TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS lampiran_tiket (
    id          SERIAL PRIMARY KEY,
    tiket_id    INTEGER REFERENCES pengaduan(id) ON DELETE CASCADE,
    storage_path TEXT NOT NULL,
    file_name    TEXT,
    mime_type    TEXT,
    uploaded_by  VARCHAR(50),
    created_at   TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS tiket_log (
    id           SERIAL PRIMARY KEY,
    tiket_id     INTEGER REFERENCES pengaduan(id) ON DELETE CASCADE,
    action       VARCHAR(50) DEFAULT 'status_update',
    status_lama  VARCHAR(30),
    status_baru  VARCHAR(30),
    changed_by   VARCHAR(50),
    catatan      TEXT,
    created_at   TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS tiket_komentar (
    id          SERIAL PRIMARY KEY,
    tiket_id    INTEGER REFERENCES pengaduan(id) ON DELETE CASCADE,
    admin_user  VARCHAR(50),
    isi         TEXT NOT NULL,
    created_at  TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS tiket_template (
    id          SERIAL PRIMARY KEY,
    judul       TEXT NOT NULL UNIQUE,
    isi         TEXT NOT NULL,
    created_by  VARCHAR(50),
    created_at  TIMESTAMP DEFAULT NOW()
);


CREATE TABLE IF NOT EXISTS teknisi_registration_codes (
    id          SERIAL PRIMARY KEY,
    kode        VARCHAR(40) UNIQUE NOT NULL,
    aktif       BOOLEAN DEFAULT TRUE,
    max_use     INTEGER DEFAULT 1,
    used_count  INTEGER DEFAULT 0,
    created_by  VARCHAR(50),
    expired_at  TIMESTAMP,
    created_at  TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS dashboard_notifications (
    id          SERIAL PRIMARY KEY,
    tipe        VARCHAR(60) DEFAULT 'info',
    title       TEXT NOT NULL,
    message     TEXT,
    url         TEXT,
    target_role VARCHAR(50) DEFAULT 'admin',
    target_user VARCHAR(50),
    is_read     BOOLEAN DEFAULT FALSE,
    metadata    JSONB DEFAULT '{}'::jsonb,
    created_at  TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS notifikasi_log (
    id          SERIAL PRIMARY KEY,
    channel     VARCHAR(20),
    target      TEXT,
    tipe        VARCHAR(50),
    status      VARCHAR(20) DEFAULT 'pending',
    pesan       TEXT,
    error       TEXT,
    created_at  TIMESTAMP DEFAULT NOW()
);


CREATE TABLE IF NOT EXISTS activity_log (
    id           SERIAL PRIMARY KEY,
    actor_user   VARCHAR(50),
    actor_role   VARCHAR(30),
    action       VARCHAR(80) NOT NULL,
    entity_type  VARCHAR(50),
    entity_id    TEXT,
    description  TEXT,
    ip_address   TEXT,
    user_agent   TEXT,
    metadata     JSONB DEFAULT '{}'::jsonb,
    created_at   TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS notifikasi_template (
    id          SERIAL PRIMARY KEY,
    tipe        VARCHAR(60) NOT NULL,
    channel     VARCHAR(20) NOT NULL CHECK (channel IN ('whatsapp','email','telegram')),
    judul       TEXT,
    isi         TEXT NOT NULL,
    aktif       BOOLEAN DEFAULT TRUE,
    created_by  VARCHAR(50),
    created_at  TIMESTAMP DEFAULT NOW(),
    updated_at  TIMESTAMP DEFAULT NOW(),
    UNIQUE (tipe, channel)
);

CREATE TABLE IF NOT EXISTS user_sessions (
    sid    VARCHAR NOT NULL COLLATE "default",
    sess   JSON    NOT NULL,
    expire TIMESTAMP(6) NOT NULL,
    CONSTRAINT session_pkey PRIMARY KEY (sid) NOT DEFERRABLE INITIALLY IMMEDIATE
);

CREATE INDEX IF NOT EXISTS idx_users_role              ON users(role);
CREATE INDEX IF NOT EXISTS idx_users_telegram          ON users(telegram_chat_id);
CREATE INDEX IF NOT EXISTS idx_pelanggan_hp            ON pelanggan(no_hp);
CREATE INDEX IF NOT EXISTS idx_pelanggan_status        ON pelanggan(status_pelanggan);
CREATE INDEX IF NOT EXISTS idx_pengaduan_id_vryx       ON pengaduan(id_vryx);
CREATE INDEX IF NOT EXISTS idx_pengaduan_status        ON pengaduan(status);
CREATE INDEX IF NOT EXISTS idx_pengaduan_prioritas     ON pengaduan(prioritas);
CREATE INDEX IF NOT EXISTS idx_pengaduan_tanggal       ON pengaduan(tanggal DESC);
CREATE INDEX IF NOT EXISTS idx_pengaduan_assigned      ON pengaduan(assigned_to);
CREATE INDEX IF NOT EXISTS idx_pengaduan_resolved      ON pengaduan(resolved_at);
CREATE INDEX IF NOT EXISTS idx_lampiran_tiket          ON lampiran_tiket(tiket_id);
CREATE INDEX IF NOT EXISTS idx_tiket_log_tiket_id      ON tiket_log(tiket_id);
CREATE INDEX IF NOT EXISTS idx_komentar_tiket_id       ON tiket_komentar(tiket_id);
CREATE INDEX IF NOT EXISTS idx_notifikasi_created      ON notifikasi_log(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_dash_notif_created      ON dashboard_notifications(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_dash_notif_unread       ON dashboard_notifications(is_read);
CREATE INDEX IF NOT EXISTS idx_tech_code_kode          ON teknisi_registration_codes(kode);
CREATE INDEX IF NOT EXISTS IDX_session_expire          ON user_sessions(expire);
CREATE INDEX IF NOT EXISTS idx_activity_created       ON activity_log(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_activity_actor         ON activity_log(actor_user);
CREATE INDEX IF NOT EXISTS idx_activity_entity        ON activity_log(entity_type, entity_id);
CREATE INDEX IF NOT EXISTS idx_notif_template_tipe    ON notifikasi_template(tipe, channel);


CREATE TABLE IF NOT EXISTS inventory_items (
    id             SERIAL PRIMARY KEY,
    kode_barang    VARCHAR(80) UNIQUE NOT NULL,
    nama_barang    TEXT NOT NULL,
    kategori       TEXT,
    satuan         VARCHAR(30) DEFAULT 'pcs',
    stok           NUMERIC(14,3) DEFAULT 0 CHECK (stok >= 0),
    minimum_stok   NUMERIC(14,3) DEFAULT 0 CHECK (minimum_stok >= 0),
    lokasi         TEXT,
    supplier       TEXT,
    harga_beli     NUMERIC(14,2),
    catatan        TEXT,
    aktif          BOOLEAN DEFAULT TRUE,
    created_by     VARCHAR(50),
    created_at     TIMESTAMP DEFAULT NOW(),
    updated_at     TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS inventory_movements (
    id                SERIAL PRIMARY KEY,
    item_id           INTEGER REFERENCES inventory_items(id) ON DELETE CASCADE,
    tipe              VARCHAR(20) NOT NULL CHECK (tipe IN ('masuk','keluar','adjustment')),
    jumlah            NUMERIC(14,3) NOT NULL CHECK (jumlah > 0),
    stok_sebelum      NUMERIC(14,3) NOT NULL DEFAULT 0,
    stok_sesudah      NUMERIC(14,3) NOT NULL DEFAULT 0,
    tujuan            TEXT,
    teknisi_username  VARCHAR(50),
    tiket_id          INTEGER REFERENCES pengaduan(id) ON DELETE SET NULL,
    id_vryx           VARCHAR(40) REFERENCES pelanggan(id_vryx) ON DELETE SET NULL,
    supplier          TEXT,
    no_invoice        TEXT,
    no_surat_jalan    TEXT,
    referensi         TEXT,
    catatan           TEXT,
    created_by        VARCHAR(50),
    created_at        TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS inventory_attachments (
    id            SERIAL PRIMARY KEY,
    movement_id   INTEGER REFERENCES inventory_movements(id) ON DELETE CASCADE,
    jenis         VARCHAR(40) DEFAULT 'bukti' CHECK (jenis IN ('invoice','surat_jalan','bukti','foto_barang')),
    storage_path  TEXT NOT NULL,
    file_name     TEXT,
    mime_type     TEXT,
    uploaded_by   VARCHAR(50),
    created_at    TIMESTAMP DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_inventory_items_kode      ON inventory_items(kode_barang);
CREATE INDEX IF NOT EXISTS idx_inventory_items_low       ON inventory_items(stok, minimum_stok);
CREATE INDEX IF NOT EXISTS idx_inventory_movements_item  ON inventory_movements(item_id);
CREATE INDEX IF NOT EXISTS idx_inventory_movements_tipe  ON inventory_movements(tipe);
CREATE INDEX IF NOT EXISTS idx_inventory_movements_date  ON inventory_movements(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_inventory_movements_ticket ON inventory_movements(tiket_id);
CREATE INDEX IF NOT EXISTS idx_inventory_attachments_movement ON inventory_attachments(movement_id);


-- Starlite v9.5.16 — Warehouse ONT Batch + Scan Cepat
-- Aman dijalankan berulang kali.

CREATE TABLE IF NOT EXISTS warehouse_ont_batches (
    id              SERIAL PRIMARY KEY,
    batch_code      VARCHAR(80) UNIQUE NOT NULL,
    item_id         INTEGER REFERENCES inventory_items(id) ON DELETE SET NULL,
    merk            TEXT,
    tipe            TEXT,
    supplier        TEXT,
    jumlah_fisik    INTEGER DEFAULT 0,
    jumlah_sn       INTEGER DEFAULT 0,
    no_surat_jalan  TEXT,
    referensi       TEXT,
    catatan         TEXT,
    movement_id     INTEGER REFERENCES inventory_movements(id) ON DELETE SET NULL,
    created_by      VARCHAR(50),
    created_at      TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS warehouse_ont_units (
    id                    SERIAL PRIMARY KEY,
    batch_id              INTEGER REFERENCES warehouse_ont_batches(id) ON DELETE SET NULL,
    item_id               INTEGER REFERENCES inventory_items(id) ON DELETE SET NULL,
    sn_ont                VARCHAR(120) UNIQUE NOT NULL,
    merk                  TEXT,
    tipe                  TEXT,
    status                VARCHAR(30) DEFAULT 'STOK_WAREHOUSE',
    teknisi_username      VARCHAR(50),
    movement_in_id        INTEGER REFERENCES inventory_movements(id) ON DELETE SET NULL,
    movement_out_id       INTEGER REFERENCES inventory_movements(id) ON DELETE SET NULL,
    installation_order_id INTEGER REFERENCES installation_orders(id) ON DELETE SET NULL,
    id_vryx               VARCHAR(40) REFERENCES pelanggan(id_vryx) ON DELETE SET NULL,
    catatan               TEXT,
    created_by            VARCHAR(50),
    created_at            TIMESTAMP DEFAULT NOW(),
    updated_at            TIMESTAMP DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_warehouse_ont_units_status  ON warehouse_ont_units(status);
CREATE INDEX IF NOT EXISTS idx_warehouse_ont_units_teknisi ON warehouse_ont_units(teknisi_username);
CREATE INDEX IF NOT EXISTS idx_warehouse_ont_units_batch   ON warehouse_ont_units(batch_id);
CREATE INDEX IF NOT EXISTS idx_warehouse_ont_batches_date  ON warehouse_ont_batches(created_at DESC);




INSERT INTO users (username, password, nama, role, email, no_hp)
VALUES ('admin', '$2a$12$KbRT32CvVwl6m/3.LYbLO.XwI/KybOH2/5HwHRd6uEKiUd7C5Fose', 'Administrator Starlite', 'superadmin', NULL, NULL)
ON CONFLICT (username) DO NOTHING;

INSERT INTO tiket_template (judul, isi, created_by) VALUES
('Tiket Diterima',    'Halo {nama}, laporan Anda telah kami terima. Nomor tiket: {kode_tiket}. Tim Starlite akan segera menindaklanjuti.', 'system'),
('Sedang Ditangani',  'Halo {nama}, tiket {kode_tiket} saat ini sedang dalam proses penanganan oleh tim teknis Starlite.', 'system'),
('Teknisi Ditugaskan','Halo {nama}, teknisi Starlite telah ditugaskan untuk tiket {kode_tiket}. Mohon standby jika tim kami membutuhkan konfirmasi lokasi.', 'system'),
('Tiket Selesai',     'Halo {nama}, tiket {kode_tiket} telah selesai. Terima kasih sudah menggunakan layanan Starlite.', 'system'),
('Butuh Info Lebih',  'Halo {nama}, kami membutuhkan informasi tambahan untuk memproses tiket {kode_tiket}. Mohon balas dengan detail kendala.', 'system')
ON CONFLICT (judul) DO NOTHING;


INSERT INTO notifikasi_template (tipe, channel, judul, isi, created_by) VALUES
('pelanggan_baru','whatsapp','Data pelanggan Starlite aktif','Halo *{nama}*,

Data pelanggan *{app_name}* Anda telah aktif.

ID Pelanggan: *{id_vryx}*
Paket: {paket_layanan}
Alamat: {alamat}

Simpan ID ini untuk membuat laporan gangguan.', 'system'),
('pelanggan_baru','email','Data pelanggan {app_name} aktif','<p>Halo <b>{nama}</b>, data pelanggan <b>{app_name}</b> Anda telah aktif.</p><p>ID Pelanggan: <b>{id_vryx}</b></p><p>Paket: {paket_layanan}</p>', 'system'),
('tiket_baru','whatsapp','Tiket berhasil dibuat','Halo *{nama}*,

Laporan Anda berhasil kami terima.

Nomor Tiket: *{kode_tiket}*
Kategori: {kategori}
Prioritas: *{prioritas}*
Status: *{status}*
SLA: {sla_deadline}

Tim {app_name} akan segera menindaklanjuti.', 'system'),
('tiket_baru','email','Tiket {kode_tiket} berhasil dibuat','<p>Halo <b>{nama}</b>, tiket <b>{kode_tiket}</b> berhasil dibuat.</p><p>Status: {status}<br>Prioritas: {prioritas}<br>SLA: {sla_deadline}</p>', 'system'),
('assign_teknisi','telegram','Order gangguan baru','🛠️ <b>Order Gangguan {app_name}</b>

Tiket: <b>{kode_tiket}</b>
Pelanggan: <b>{nama}</b>
ID: <code>{id_vryx}</code>
HP: {no_hp}
Kategori: {kategori}
Prioritas: {prioritas}
SLA: {sla_deadline}
Alamat: {alamat}
Maps: {maps_url}

Keluhan:
{keluhan}', 'system'),
('assign_teknisi','whatsapp','Order gangguan baru','Order Gangguan {app_name}

Tiket: {kode_tiket}
Pelanggan: {nama}
ID: {id_vryx}
HP: {no_hp}
Kategori: {kategori}
Prioritas: {prioritas}
SLA: {sla_deadline}
Alamat: {alamat}
Maps: {maps_url}

Keluhan:
{keluhan}', 'system'),
('status_update','whatsapp','Status tiket diperbarui','Halo *{nama}*,

Status tiket {kode_tiket} diperbarui.

Status: *{status}*
Catatan: {catatan}

_Starlite Support System_', 'system'),
('tiket_selesai','whatsapp','Tiket selesai','Halo *{nama}*, tiket {kode_tiket} sudah selesai. Terima kasih sudah menggunakan layanan {app_name}.', 'system'),
('admin_gangguan_baru','telegram','Gangguan baru {kode_tiket}','🚨 <b>Gangguan Baru {app_name}</b>

Tiket: <b>{kode_tiket}</b>
Pelanggan: <b>{nama}</b>
ID: <code>{id_vryx}</code>
HP: {no_hp}
Kategori: {kategori}
Prioritas: {prioritas}
SLA: {sla_deadline}
Alamat: {alamat}
Maps: {maps_url}

Keluhan:
{keluhan}', 'system'),
('admin_gangguan_baru','whatsapp','Gangguan baru {kode_tiket}','Gangguan Baru {app_name}

Tiket: {kode_tiket}
Pelanggan: {nama}
ID: {id_vryx}
HP: {no_hp}
Kategori: {kategori}
Prioritas: {prioritas}
SLA: {sla_deadline}
Alamat: {alamat}
Maps: {maps_url}

Keluhan:
{keluhan}', 'system'),
('warehouse_masuk','telegram','Barang masuk warehouse','📥 <b>Barang Masuk Warehouse</b>

Barang: <b>{nama_barang}</b>
Jumlah: {jumlah}
Stok: {stok_sebelum} → {stok_sesudah}
Oleh: {actor}
Invoice: {no_invoice}
Surat Jalan: {no_surat_jalan}', 'system'),
('warehouse_keluar','telegram','Barang keluar warehouse','📤 <b>Barang Keluar Warehouse</b>

Barang: <b>{nama_barang}</b>
Jumlah: {jumlah}
Stok: {stok_sebelum} → {stok_sesudah}
Tujuan: {tujuan}
Teknisi: {teknisi}
Tiket: {kode_tiket}
Oleh: {actor}', 'system'),
('warehouse_low_stock','telegram','Stok menipis','⚠️ <b>Stok Menipis</b>

Barang: <b>{nama_barang}</b>
Stok saat ini: {stok_sesudah}
Minimum: {minimum_stok}
Segera lakukan restock.', 'system'),
('warehouse_masuk','whatsapp','Barang masuk warehouse','Barang Masuk Warehouse

Barang: {nama_barang}
Jumlah: {jumlah}
Stok: {stok_sebelum} → {stok_sesudah}
Oleh: {actor}
Invoice: {no_invoice}
Surat Jalan: {no_surat_jalan}', 'system'),
('warehouse_keluar','whatsapp','Barang keluar warehouse','Barang Keluar Warehouse

Barang: {nama_barang}
Jumlah: {jumlah}
Stok: {stok_sebelum} → {stok_sesudah}
Tujuan: {tujuan}
Teknisi: {teknisi}
Tiket: {kode_tiket}
Oleh: {actor}', 'system'),
('warehouse_low_stock','whatsapp','Stok menipis','Stok Menipis

Barang: {nama_barang}
Stok saat ini: {stok_sesudah}
Minimum: {minimum_stok}
Segera lakukan restock.', 'system')
ON CONFLICT (tipe, channel) DO NOTHING;


-- ==========================================================
-- STARLITE v7 — SALES, INSTALLATION & NETWORK MAPPING ADDON
-- Jalankan file ini kalau database sudah dari Starlite v6.3.
-- Kalau fresh install, cukup jalankan schema-final.sql di paket v7.
-- ==========================================================

-- Role sales untuk input calon pelanggan.
ALTER TABLE users DROP CONSTRAINT IF EXISTS users_role_check;
ALTER TABLE users ADD CONSTRAINT users_role_check CHECK (role IN ('superadmin','administrator','sales','warehouse','helpdesk','teknisi','viewer'));

-- Calon pelanggan/prospect. ID resmi Starlite boleh kosong sampai aktif.
CREATE TABLE IF NOT EXISTS prospects (
    id                    SERIAL PRIMARY KEY,
    kode_prospect          VARCHAR(40) UNIQUE NOT NULL,
    id_pelanggan_starlite  VARCHAR(30),
    nama                  TEXT NOT NULL,
    no_hp                 VARCHAR(30),
    email                 TEXT,
    alamat                TEXT,
    patokan               TEXT,
    maps_url              TEXT,
    latitude              NUMERIC(11,8),
    longitude             NUMERIC(11,8),
    paket_layanan         TEXT DEFAULT '200 Mbps',
    harga_bulanan         NUMERIC(12,2) DEFAULT 100000,
    area                  TEXT,
    catatan_sales         TEXT,
    status                VARCHAR(40) DEFAULT 'BARU' CHECK (status IN ('BARU','VALIDASI','SIAP_PASANG','DIJADWALKAN','DIKIRIM_TEKNISI','PROSES_PASANG','MENUNGGU_AKTIVASI','AKTIF','PENDING','GAGAL_PASANG','BATAL')),
    foto_ktp_path         TEXT,
    foto_ktp_name         TEXT,
    foto_rumah_path       TEXT,
    foto_rumah_name       TEXT,
    foto_patokan_path     TEXT,
    foto_patokan_name     TEXT,
    created_by            VARCHAR(50),
    activated_at          TIMESTAMP,
    created_at            TIMESTAMP DEFAULT NOW(),
    updated_at            TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS network_files (
    id             SERIAL PRIMARY KEY,
    nama_file      TEXT NOT NULL,
    original_name   TEXT,
    area           TEXT,
    total_points   INTEGER DEFAULT 0,
    uploaded_by    VARCHAR(50),
    aktif          BOOLEAN DEFAULT TRUE,
    created_at     TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS network_points (
    id              SERIAL PRIMARY KEY,
    network_file_id INTEGER REFERENCES network_files(id) ON DELETE SET NULL,
    kode            VARCHAR(80),
    nama            TEXT NOT NULL,
    tipe            VARCHAR(30) DEFAULT 'FAT' CHECK (tipe IN ('FAT','ODP','TIANG','POINT')),
    area            TEXT,
    latitude        NUMERIC(11,8) NOT NULL,
    longitude       NUMERIC(11,8) NOT NULL,
    total_ports     INTEGER,
    ports_available INTEGER,
    ports_used      INTEGER,
    status_port     VARCHAR(30) DEFAULT 'aktif',
    catatan         TEXT,
    raw_data        JSONB DEFAULT '{}'::jsonb,
    aktif           BOOLEAN DEFAULT TRUE,
    created_by      VARCHAR(50),
    created_at      TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS installation_orders (
    id                    SERIAL PRIMARY KEY,
    kode_order            VARCHAR(40) UNIQUE NOT NULL,
    prospect_id           INTEGER REFERENCES prospects(id) ON DELETE CASCADE,
    assigned_to           VARCHAR(50),
    status                VARCHAR(40) DEFAULT 'OPEN' CHECK (status IN ('OPEN','DIKIRIM','DITERIMA','JALAN','ON_SITE','PROSES','MENUNGGU_AKTIVASI','SELESAI','ESKALASI','BATAL')),
    jadwal_pemasangan     TIMESTAMP,
    catatan_admin         TEXT,
    network_point_id      INTEGER REFERENCES network_points(id) ON DELETE SET NULL,
    fat_odp_name          TEXT,
    port                  TEXT,
    jarak_meter           NUMERIC(12,2),
    panjang_kabel_meter   NUMERIC(12,2),
    sn_ont                TEXT,
    merk_ont              TEXT,
    mac_address           TEXT,
    redaman               TEXT,
    speedtest_result      TEXT,
    catatan_teknisi       TEXT,
    foto_ont_path         TEXT,
    foto_ont_name         TEXT,
    foto_redaman_path     TEXT,
    foto_redaman_name     TEXT,
    foto_speedtest_path   TEXT,
    foto_speedtest_name   TEXT,
    foto_instalasi_path   TEXT,
    foto_instalasi_name   TEXT,
    checklist             JSONB DEFAULT '{}'::jsonb,
    created_by            VARCHAR(50),
    created_at            TIMESTAMP DEFAULT NOW(),
    updated_at            TIMESTAMP DEFAULT NOW(),
    selesai_at            TIMESTAMP
);

CREATE TABLE IF NOT EXISTS installation_logs (
    id           SERIAL PRIMARY KEY,
    order_id     INTEGER REFERENCES installation_orders(id) ON DELETE CASCADE,
    action       VARCHAR(60) NOT NULL,
    status_baru  VARCHAR(40),
    changed_by   VARCHAR(50),
    catatan      TEXT,
    created_at   TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS network_point_ports (
    id                    SERIAL PRIMARY KEY,
    network_point_id       INTEGER NOT NULL REFERENCES network_points(id) ON DELETE CASCADE,
    port_label             VARCHAR(40) NOT NULL,
    status                 VARCHAR(20) NOT NULL DEFAULT 'tersedia' CHECK (status IN ('tersedia','reserved','dipakai','rusak')),
    installation_order_id  INTEGER REFERENCES installation_orders(id) ON DELETE SET NULL,
    id_internal            VARCHAR(40),
    reserved_by            VARCHAR(50),
    catatan                TEXT,
    created_at             TIMESTAMP DEFAULT NOW(),
    updated_at             TIMESTAMP DEFAULT NOW(),
    UNIQUE (network_point_id, port_label)
);

ALTER TABLE inventory_movements ADD COLUMN IF NOT EXISTS prospect_id INTEGER REFERENCES prospects(id) ON DELETE SET NULL;
ALTER TABLE inventory_movements ADD COLUMN IF NOT EXISTS installation_order_id INTEGER REFERENCES installation_orders(id) ON DELETE SET NULL;

CREATE INDEX IF NOT EXISTS idx_prospects_status       ON prospects(status);
CREATE INDEX IF NOT EXISTS idx_prospects_created      ON prospects(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_prospects_official_id  ON prospects(id_pelanggan_starlite);
CREATE INDEX IF NOT EXISTS idx_install_orders_status  ON installation_orders(status);
CREATE INDEX IF NOT EXISTS idx_install_orders_assigned ON installation_orders(assigned_to);
CREATE INDEX IF NOT EXISTS idx_install_orders_prospect ON installation_orders(prospect_id);
CREATE INDEX IF NOT EXISTS idx_install_logs_order     ON installation_logs(order_id);
CREATE INDEX IF NOT EXISTS idx_network_points_geo     ON network_points(latitude, longitude);
CREATE INDEX IF NOT EXISTS idx_network_points_tipe    ON network_points(tipe);
CREATE INDEX IF NOT EXISTS idx_network_point_ports_point    ON network_point_ports(network_point_id);
CREATE INDEX IF NOT EXISTS idx_network_point_ports_status   ON network_point_ports(status);
CREATE INDEX IF NOT EXISTS idx_network_point_ports_order    ON network_point_ports(installation_order_id);
CREATE INDEX IF NOT EXISTS idx_network_point_ports_internal ON network_point_ports(id_internal);

CREATE INDEX IF NOT EXISTS idx_inventory_movements_install ON inventory_movements(installation_order_id);

INSERT INTO notifikasi_template (tipe, channel, judul, isi, created_by) VALUES
('prospect_new','telegram','Calon pelanggan baru','👤 <b>Calon Pelanggan Baru</b>\n\nKode: <b>{kode_prospect}</b>\nNama: {nama}\nHP: {no_hp}\nPaket: {paket_layanan}\nArea: {area}\nSales: {created_by}', 'system'),
('install_order','telegram','Order pemasangan baru','🧰 <b>Order Pemasangan {app_name}</b>\n\nOrder: <b>{kode_order}</b>\nProspect: <code>{kode_prospect}</code>\nNama: <b>{nama}</b>\nHP: {no_hp}\nPaket: {paket_layanan}\nAlamat: {alamat}\nMaps: {maps_url}\nCatatan Sales: {catatan_sales}', 'system'),
('install_done','telegram','Pemasangan selesai','✅ <b>Pemasangan Selesai</b>\n\nOrder: {kode_order}\nNama: {nama}\nSN ONT: {sn_ont}\nFAT/ODP: {fat_odp_name}\nMenunggu aktivasi admin.', 'system')
ON CONFLICT (tipe, channel) DO NOTHING;



-- v8.1 sequence sync dan detail port FAT/ODP
DO $$
DECLARE
    max_prospect INT;
    max_customer INT;
    max_order INT;
BEGIN
    SELECT COALESCE(MAX((regexp_match(kode_prospect, '^PROS-([0-9]{6})$'))[1]::int), 0)
    INTO max_prospect FROM prospects WHERE kode_prospect ~ '^PROS-[0-9]{6}$';
    PERFORM setval('starlite_prospect_seq', GREATEST(max_prospect, 1), max_prospect > 0);

    SELECT COALESCE(MAX((regexp_match(id_vryx, '^CUST-([0-9]{6})$'))[1]::int), 0)
    INTO max_customer FROM pelanggan WHERE id_vryx ~ '^CUST-[0-9]{6}$';
    PERFORM setval('starlite_customer_seq', GREATEST(max_customer, 1), max_customer > 0);

    SELECT COALESCE(MAX((regexp_match(kode_order, '^WO-([0-9]{6})$'))[1]::int), 0)
    INTO max_order FROM installation_orders WHERE kode_order ~ '^WO-[0-9]{6}$';
    PERFORM setval('starlite_work_order_seq', GREATEST(max_order, 1), max_order > 0);
END $$;

CREATE INDEX IF NOT EXISTS idx_network_point_ports_point    ON network_point_ports(network_point_id);
CREATE INDEX IF NOT EXISTS idx_network_point_ports_status   ON network_point_ports(status);
CREATE INDEX IF NOT EXISTS idx_network_point_ports_order    ON network_point_ports(installation_order_id);
CREATE INDEX IF NOT EXISTS idx_network_point_ports_internal ON network_point_ports(id_internal);

-- Supabase Storage:
-- Buat bucket private: starlite-attachments
-- Storage → New bucket → Name: starlite-attachments → Public: OFF


-- v8 core defaults and follow-up indexes
ALTER TABLE pelanggan ADD COLUMN IF NOT EXISTS id_pelanggan_starlite VARCHAR(30);
ALTER TABLE pelanggan ADD COLUMN IF NOT EXISTS harga_bulanan NUMERIC(12,2) DEFAULT 100000;
ALTER TABLE prospects ADD COLUMN IF NOT EXISTS harga_bulanan NUMERIC(12,2) DEFAULT 100000;
ALTER TABLE network_points ADD COLUMN IF NOT EXISTS total_ports INTEGER;
ALTER TABLE network_points ADD COLUMN IF NOT EXISTS ports_available INTEGER;
ALTER TABLE network_points ADD COLUMN IF NOT EXISTS ports_used INTEGER;
ALTER TABLE network_points ADD COLUMN IF NOT EXISTS status_port VARCHAR(30) DEFAULT 'aktif';
ALTER TABLE installation_orders ADD COLUMN IF NOT EXISTS checklist JSONB DEFAULT '{}'::jsonb;
UPDATE prospects SET paket_layanan='200 Mbps' WHERE paket_layanan IS NULL OR paket_layanan='';
UPDATE prospects SET harga_bulanan=100000 WHERE harga_bulanan IS NULL;
UPDATE pelanggan SET paket_layanan='200 Mbps' WHERE paket_layanan IS NULL OR paket_layanan='';
UPDATE pelanggan SET harga_bulanan=100000 WHERE harga_bulanan IS NULL;
CREATE INDEX IF NOT EXISTS idx_pelanggan_id_resmi ON pelanggan(id_pelanggan_starlite);
CREATE INDEX IF NOT EXISTS idx_pelanggan_tanpa_id_resmi ON pelanggan(status_pelanggan) WHERE id_pelanggan_starlite IS NULL OR id_pelanggan_starlite='';
CREATE INDEX IF NOT EXISTS idx_network_points_status_port ON network_points(status_port);

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_indexes WHERE indexname='idx_pelanggan_id_resmi_unique_not_empty') THEN
        CREATE UNIQUE INDEX idx_pelanggan_id_resmi_unique_not_empty ON pelanggan(id_pelanggan_starlite) WHERE id_pelanggan_starlite IS NOT NULL AND id_pelanggan_starlite <> '';
    END IF;
END $$;
