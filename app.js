require('dotenv').config();
const express      = require('express');
const session      = require('express-session');
const bcrypt       = require('bcryptjs');
const rateLimit    = require('express-rate-limit');
const helmet       = require('helmet');
const multer       = require('multer');
const csrf         = require('csurf');
const { createClient } = require('@supabase/supabase-js');
const { body, validationResult } = require('express-validator');
const { Parser }   = require('json2csv');
const PDFDocument  = require('pdfkit');
const AdmZip       = require('adm-zip');
const axios        = require('axios');
const nodemailer   = require('nodemailer');
const path         = require('path');
const pool         = require('./db');

const app = express();
// Cloudflare Tunnel / reverse proxy support for secure cookies and rate-limit IP detection.
app.set('trust proxy', 1);

const APP_NAME = process.env.APP_NAME || 'Starlite';
const STORAGE_BUCKET = process.env.STORAGE_BUCKET || 'starlite-attachments';
const DEFAULT_PACKAGE_NAME = process.env.DEFAULT_PACKAGE_NAME || '200 Mbps';
const DEFAULT_PACKAGE_PRICE = Number(process.env.DEFAULT_PACKAGE_PRICE || 100000);
const STATUS_OPTIONS = ['Pending','Proses','Dalam Perjalanan','On Site','Eskalasi','Selesai','Dibatalkan'];
const PRIORITY_OPTIONS = ['Low','Medium','High','Critical'];
const ROLE_OPTIONS = ['superadmin','administrator','sales','warehouse','helpdesk','teknisi','viewer'];
const TELEGRAM_REGISTER_ROLES = ['teknisi','sales','warehouse','owner'];
const ADMIN_NOTIFY_ROLES = ['superadmin','administrator','helpdesk'];
const TELEGRAM_POLLING_ENABLED = String(process.env.TELEGRAM_POLLING_ENABLED || 'true').toLowerCase() !== 'false';
const TELEGRAM_DELETE_WEBHOOK_ON_POLLING = String(process.env.TELEGRAM_DELETE_WEBHOOK_ON_POLLING || 'true').toLowerCase() !== 'false';


// ============================================================
// SUPABASE CLIENT (untuk Storage & Realtime)
// ============================================================
const SUPABASE_SERVICE_SECRET = process.env.SUPABASE_SERVICE_KEY || process.env.SUPABASE_SERVICE_ROLE_KEY;
if (!process.env.SUPABASE_URL || !SUPABASE_SERVICE_SECRET) {
    throw new Error('SUPABASE_URL dan SUPABASE_SERVICE_KEY atau SUPABASE_SERVICE_ROLE_KEY wajib diisi di file .env');
}
const supabase = createClient(
    process.env.SUPABASE_URL,
    SUPABASE_SERVICE_SECRET
);

// ============================================================
// MULTER — in-memory storage (upload ke Supabase Storage, admin only)
// ============================================================
function envPositiveNumber(name, fallback) {
    const raw = Number(process.env[name]);
    return Number.isFinite(raw) && raw > 0 ? raw : fallback;
}

const GENERAL_UPLOAD_MAX_MB = envPositiveNumber('GENERAL_UPLOAD_MAX_MB', envPositiveNumber('FILE_UPLOAD_MAX_MB', 20));
const MAP_UPLOAD_MAX_MB = envPositiveNumber('MAP_UPLOAD_MAX_MB', envPositiveNumber('KML_UPLOAD_MAX_MB', 100));
const AVATAR_FIELD_MAX_MB = envPositiveNumber('AVATAR_FIELD_MAX_MB', 12);

const upload = multer({
    storage: multer.memoryStorage(),
    limits: {
        fileSize: GENERAL_UPLOAD_MAX_MB * 1024 * 1024,
        fieldSize: AVATAR_FIELD_MAX_MB * 1024 * 1024,
    },
    fileFilter: (req, file, cb) => {
        const allowed = ['image/jpeg','image/png','image/webp','image/gif','application/pdf'];
        const allowedExt = ['.kml', '.kmz'];
        const ext = path.extname(file.originalname || '').toLowerCase();
        if (allowed.includes(file.mimetype) || allowedExt.includes(ext)) cb(null, true);
        else cb(new Error('File harus berupa gambar, PDF, KML, atau KMZ'));
    }
});

// Khusus import Network Map: KML/KMZ biasanya bisa lebih besar dari foto biasa.
// Dibuat uploader terpisah supaya upload peta tidak mentok limit 5MB.
const mapUpload = multer({
    storage: multer.memoryStorage(),
    limits: {
        fileSize: MAP_UPLOAD_MAX_MB * 1024 * 1024,
        fieldSize: 2 * 1024 * 1024,
    },
    fileFilter: (req, file, cb) => {
        const ext = path.extname(file.originalname || '').toLowerCase();
        if (['.kml', '.kmz'].includes(ext)) cb(null, true);
        else cb(new Error('File harus berupa KML atau KMZ'));
    }
});

function networkMapUpload(req, res, next) {
    mapUpload.single('kml_file')(req, res, (err) => {
        if (!err) return next();
        console.error('[Network Map Upload]', err);
        let msg = err.message || 'Gagal upload KML/KMZ';
        if (err instanceof multer.MulterError && err.code === 'LIMIT_FILE_SIZE') {
            msg = `File KML/KMZ terlalu besar. Maksimal ${MAP_UPLOAD_MAX_MB}MB. Jika masih besar, kompres KML menjadi KMZ atau pecah per area.`;
        } else if (err instanceof multer.MulterError && err.code === 'LIMIT_FIELD_VALUE') {
            msg = 'Data form terlalu besar. Coba upload ulang file KML/KMZ saja.';
        }
        return res.redirect('/admin/network-map?error=' + encodeURIComponent(msg));
    });
}

// ============================================================
// MIDDLEWARE
// ============================================================
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.urlencoded({ extended: true, limit: '10mb' }));
app.use(express.json({ limit: '10mb' }));
app.use('/static', express.static(path.join(__dirname, 'public'), { maxAge: '7d' }));
app.set('view engine', 'ejs');

// ============================================================
// FIX #9 — Session Store Production
// Gunakan connect-pg-simple di production untuk persistensi
// session antar restart & multi-instance.
// ============================================================
let sessionStore;
if (process.env.NODE_ENV === 'production' && process.env.DATABASE_URL) {
    try {
        const pgSession = require('connect-pg-simple')(session);
        sessionStore = new pgSession({
            conString: process.env.DATABASE_URL,
            tableName: 'user_sessions',
            createTableIfMissing: true,
        });
    } catch (_) {
        console.warn('[Session] connect-pg-simple tidak ditemukan, pakai MemoryStore.');
    }
}

const SESSION_MAX_AGE_MS = Number(process.env.SESSION_MAX_AGE_MS || (1000 * 60 * 60 * 24 * 365));
const SESSION_SECRET = process.env.SESSION_SECRET || '';
if (process.env.NODE_ENV === 'production' && SESSION_SECRET.length < 32) {
    throw new Error('SESSION_SECRET wajib diisi minimal 32 karakter di production.');
}

app.use(session({
    store: sessionStore || undefined,
    secret: SESSION_SECRET || 'starlite-dev-secret-change-before-production',
    resave: false,
    saveUninitialized: false,
    rolling: true,
    cookie: {
        httpOnly: true,
        secure: process.env.NODE_ENV === 'production',
        sameSite: 'lax',
        maxAge: SESSION_MAX_AGE_MS
    }
}));

const loginLimiter  = rateLimit({ windowMs: 15*60*1000, max: 10 });
const publicLimiter = rateLimit({ windowMs: 5*60*1000, max: 20 });

// CSRF Protection
const csrfProtection = csrf({ cookie: false });

// ============================================================
// NODEMAILER TRANSPORTER — cached, tidak dibuat ulang tiap kirim
// ============================================================
let emailTransporter = null;
function getTransporter() {
    if (!process.env.SMTP_USER) return null;
    if (!emailTransporter) {
        emailTransporter = nodemailer.createTransport({
            host: process.env.SMTP_HOST || 'smtp.gmail.com',
            port: 587,
            auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS }
        });
    }
    return emailTransporter;
}

// ============================================================
// HELPERS
// ============================================================
function requireAdmin(req, res, next) {
    if (req.session?.isAdmin) return next();
    res.redirect('/admin/login');
}
function requireSuperadmin(req, res, next) {
    if (req.session?.isAdmin && req.session?.adminRole === 'superadmin') return next();
    res.redirect('/admin');
}
function requireAdminManager(req, res, next) {
    if (req.session?.isAdmin && ['superadmin','administrator'].includes(req.session?.adminRole)) return next();
    res.redirect('/admin');
}
function requireWarehouse(req, res, next) {
    if (req.session?.isAdmin && ['superadmin','administrator','warehouse','helpdesk'].includes(req.session?.adminRole)) return next();
    res.redirect('/admin');
}
function requireSalesAccess(req, res, next) {
    if (req.session?.isAdmin && ['superadmin','administrator','sales','helpdesk'].includes(req.session?.adminRole)) return next();
    res.redirect('/admin');
}
function requireProjectAccess(req, res, next) {
    if (req.session?.isAdmin && ['superadmin','administrator','helpdesk','teknisi'].includes(req.session?.adminRole)) return next();
    res.redirect('/admin');
}
function requireProjectManager(req, res, next) {
    if (req.session?.isAdmin && ['superadmin','administrator','helpdesk'].includes(req.session?.adminRole)) return next();
    res.redirect('/admin');
}
function requireNetworkAccess(req, res, next) {
    if (req.session?.isAdmin && ['superadmin','administrator','helpdesk','teknisi'].includes(req.session?.adminRole)) return next();
    res.redirect('/admin');
}
function requireNetworkManager(req, res, next) {
    if (req.session?.isAdmin && ['superadmin','administrator','helpdesk'].includes(req.session?.adminRole)) return next();
    res.redirect('/admin');
}
function requireHelpdeskAccess(req, res, next) {
    if (req.session?.isAdmin && ['superadmin','administrator','helpdesk','teknisi'].includes(req.session?.adminRole)) return next();
    res.redirect('/admin');
}
function requireHelpdeskManager(req, res, next) {
    if (req.session?.isAdmin && ['superadmin','administrator','helpdesk'].includes(req.session?.adminRole)) return next();
    res.redirect('/admin');
}
function requireSalesRole(req, res, next) {
    if (req.session?.isAdmin && req.session?.adminRole === 'sales') return next();
    if (!req.session?.isAdmin) return res.redirect('/admin/login');
    res.redirect('/admin');
}
function requireTechnisiRole(req, res, next) {
    if (req.session?.isAdmin && req.session?.adminRole === 'teknisi') return next();
    if (!req.session?.isAdmin) return res.redirect('/admin/login');
    res.redirect('/admin');
}
function isFullAccessRole(role) {
    return ['superadmin','administrator','helpdesk'].includes(role);
}
function isHelpdeskManagerRole(role) {
    return ['superadmin','administrator','helpdesk'].includes(role);
}
function canAccessTicket(req, tiket={}) {
    if (isHelpdeskManagerRole(req.session?.adminRole)) return true;
    return req.session?.adminRole === 'teknisi' && tiket?.assigned_to === req.session?.adminUser;
}
function ensureTechnicianOwnsOrder(req, order) {
    return req.session?.adminRole !== 'teknisi' || order?.assigned_to === req.session?.adminUser;
}
function sanitize(str) {
    if (!str) return '';
    // Simpan teks asli yang sudah di-trim. Escape dilakukan saat render via EJS <%= %>.
    return String(str).replace(/\0/g, '').trim();
}
function formatTgl(d) {
    if (!d) return '-';
    return new Date(d).toLocaleString('id-ID', { day:'2-digit', month:'short', year:'numeric', hour:'2-digit', minute:'2-digit' });
}
function formatRupiah(value) {
    const n = Number(value || 0);
    if (!Number.isFinite(n)) return 'Rp0';
    return 'Rp' + n.toLocaleString('id-ID');
}
function paketDefaultLabel() {
    return `${DEFAULT_PACKAGE_NAME} — ${formatRupiah(DEFAULT_PACKAGE_PRICE)}`;
}
function customerStatusLabel(pl={}) {
    if ((pl.status_pelanggan || '').toLowerCase() === 'aktif' && !pl.id_pelanggan_starlite) return 'Aktif - ID Resmi Belum Ada';
    const map = { aktif:'Aktif', nonaktif:'Nonaktif', suspend:'Suspend', calon:'Calon' };
    return map[pl.status_pelanggan] || pl.status_pelanggan || '-';
}
function parseChecklist(raw) {
    if (!raw) return {};
    if (typeof raw === 'object' && !Array.isArray(raw)) return raw;
    try { return JSON.parse(raw); } catch (_) { return {}; }
}
function buildInstallationChecklist(body={}) {
    const keys = ['cek_lokasi','cek_fat_odp','tarik_kabel','pasang_ont','input_sn_ont','upload_foto_ont','test_koneksi','upload_speedtest_redaman','selesai'];
    return keys.reduce((acc, key) => { acc[key] = body[key] === 'on' || body[key] === 'true'; return acc; }, {});
}
function slaWarning(deadline, status) {
    if (status==='Selesai' || !deadline) return null;
    const diff = new Date(deadline) - new Date();
    if (diff < 0) return 'overdue';
    if (diff < 1000*60*60*6)  return 'critical';
    if (diff < 1000*60*60*24) return 'warning';
    return null;
}
function isSLABreached(deadline) { return deadline && new Date() > new Date(deadline); }

// Normalisasi ID pelanggan/pencarian publik.
// ID internal bisa PROS-000001/CUST-000001, sedangkan ID resmi Starlite boleh STL-xxxxx.
function normalizeCustomerLookup(raw) {
    if (!raw) return '';
    let id = String(raw).trim().toUpperCase().replace(/\s+/g, '').replace(/_/g, '-');
    if (!id) return '';
    if (/^\d+$/.test(id)) return 'STL-' + id;
    const m = id.match(/^(PROS|CUST|STL|VRX)-?(\d+)$/);
    if (m) {
        const prefix = m[1];
        const num = prefix === 'PROS' || prefix === 'CUST' ? m[2].padStart(6, '0') : m[2];
        return `${prefix}-${num}`;
    }
    return id;
}
function normalizeIdVryx(raw) {
    return normalizeCustomerLookup(raw);
}
function isValidCustomerLookup(id) {
    return /^(PROS|CUST)-\d{6}$/.test(id) || /^(STL|VRX)-[A-Z0-9-]{3,30}$/.test(id);
}
async function findCustomerByLookup(raw, phone='', db=pool) {
    const id = normalizeCustomerLookup(raw);
    if (!id || !isValidCustomerLookup(id)) return null;
    const phoneNorm = normalizePhone(phone);
    const params = [id];
    let phoneWhere = '';
    if (phoneNorm) {
        params.push(phoneNorm, phoneNorm.replace(/^62/, '0'));
        phoneWhere = ` AND regexp_replace(COALESCE(no_hp,''),'\\D','','g') IN ($2,$3)`;
    }
    const r = await db.query(`SELECT * FROM pelanggan WHERE (id_vryx=$1 OR id_pelanggan_starlite=$1)${phoneWhere} LIMIT 1`, params);
    return r.rows[0] || null;
}
function normalizePhone(raw) {
    let n = String(raw || '').replace(/\D/g, '');
    if (n.startsWith('0')) n = '62' + n.slice(1);
    if (!n.startsWith('62') && n.length >= 9) n = '62' + n;
    return n;
}

function splitList(raw) {
    return String(raw || '').split(',').map(v => v.trim()).filter(Boolean);
}
function statusFromBot(raw) {
    const text = String(raw || '').toLowerCase().replace(/[_-]+/g, ' ').trim();
    const map = {
        'pending': 'Pending',
        'proses': 'Proses',
        'terima': 'Proses',
        'diterima': 'Proses',
        'jalan': 'Dalam Perjalanan',
        'dalam perjalanan': 'Dalam Perjalanan',
        'perjalanan': 'Dalam Perjalanan',
        'onsite': 'On Site',
        'on site': 'On Site',
        'lokasi': 'On Site',
        'eskalasi': 'Eskalasi',
        'selesai': 'Selesai',
        'batal': 'Dibatalkan',
        'dibatalkan': 'Dibatalkan'
    };
    return map[text] || null;
}
function telegramSafe(text) {
    return String(text || '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}
function createTechUsername(name, telegramId) {
    const base = String(name || 'teknisi').toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 24) || 'teknisi';
    return `${base}_${String(telegramId || Date.now()).slice(-5)}`;
}
function createRoleUsername(name, telegramId, role='user') {
    const prefix = role === 'administrator' ? 'owner' : role;
    const baseName = String(name || prefix).toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^_+|_+$/g, '').slice(0, 20) || prefix;
    const suffix = String(telegramId || Date.now()).slice(-5);
    return `${prefix}_${baseName}_${suffix}`.replace(/_+/g, '_').slice(0, 48);
}
function normalizeTelegramRegisterRole(raw) {
    const text = String(raw || '').toLowerCase().trim();
    if (['teknisi','tech','technician','tukang','lapangan'].includes(text)) return { role:'teknisi', label:'Teknisi' };
    if (['sales','marketing','seller'].includes(text)) return { role:'sales', label:'Sales' };
    if (['warehouse','werehouse','gudang','stok','logistik','logistic'].includes(text)) return { role:'warehouse', label:'Warehouse' };
    if (['admin','administrator','owner','pemilik'].includes(text)) return { role:'administrator', label:'Admin / Owner' };
    return null;
}
function userRoleLabel(role) {
    const map = { superadmin:'Superadmin', administrator:'Admin / Owner', sales:'Sales', warehouse:'Warehouse', helpdesk:'Helpdesk', teknisi:'Teknisi', viewer:'Viewer' };
    return map[role] || role || '-';
}
function parseOptionalCoordinate(raw) {
    const value = sanitize(raw).replace(',', '.');
    if (!value) return null;
    if (!/^-?\d{1,3}(\.\d+)?$/.test(value)) return null;
    const numberValue = Number(value);
    return Number.isFinite(numberValue) ? numberValue : null;
}
function extractCoordinatesFromMaps(raw) {
    const text = sanitize(raw);
    if (!text) return { latitude: null, longitude: null };

    const patterns = [
        /@(-?\d+(?:\.\d+)?),\s*(-?\d+(?:\.\d+)?)/i,
        /!3d(-?\d+(?:\.\d+)?).*?!4d(-?\d+(?:\.\d+)?)/i,
        /[?&]q=(-?\d+(?:\.\d+)?),\s*(-?\d+(?:\.\d+)?)/i,
        /[?&]ll=(-?\d+(?:\.\d+)?),\s*(-?\d+(?:\.\d+)?)/i
    ];

    for (const pattern of patterns) {
        const match = text.match(pattern);
        if (match) return { latitude: Number(match[1]), longitude: Number(match[2]) };
    }

    return { latitude: null, longitude: null };
}
function resolveCoordinates({ latitude, longitude, maps_url }) {
    let lat = parseOptionalCoordinate(latitude);
    let lng = parseOptionalCoordinate(longitude);

    // Jika kolom latitude/longitude kosong atau tidak valid, coba ambil otomatis dari URL Google Maps.
    if (lat === null || lng === null) {
        const fromMaps = extractCoordinatesFromMaps(maps_url);
        if (lat === null) lat = fromMaps.latitude;
        if (lng === null) lng = fromMaps.longitude;
    }

    // Validasi rentang koordinat. Jika tidak masuk akal, simpan null agar insert tidak gagal.
    if (lat !== null && (lat < -90 || lat > 90)) lat = null;
    if (lng !== null && (lng < -180 || lng > 180)) lng = null;

    return { latitude: lat, longitude: lng };
}

function haversineMeters(lat1, lon1, lat2, lon2) {
    if ([lat1, lon1, lat2, lon2].some(v => v === null || v === undefined || Number.isNaN(Number(v)))) return null;
    const R = 6371000;
    const toRad = d => Number(d) * Math.PI / 180;
    const dLat = toRad(lat2 - lat1);
    const dLon = toRad(lon2 - lon1);
    const a = Math.sin(dLat/2)**2 + Math.cos(toRad(lat1)) * Math.cos(toRad(lat2)) * Math.sin(dLon/2)**2;
    return Math.round(R * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1-a)));
}
function formatMeters(m) {
    if (m === null || m === undefined) return '-';
    return m >= 1000 ? `${(m/1000).toFixed(2)} km` : `${m} m`;
}

function stripKmlText(value='') {
    return String(value || '').replace(/<!\[CDATA\[|\]\]>/g,'').replace(/<[^>]+>/g,' ').replace(/&nbsp;/g,' ').trim();
}
function escapeRegExp(value='') {
    return String(value).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}
function kmlField(block, names=[]) {
    for (const rawName of names) {
        const name = escapeRegExp(rawName);
        const dataRe = new RegExp(`<Data[^>]*name=["']${name}["'][^>]*>[\\s\\S]*?<value[^>]*>([\\s\\S]*?)<\/value>[\\s\\S]*?<\/Data>`, 'i');
        const simpleRe = new RegExp(`<SimpleData[^>]*name=["']${name}["'][^>]*>([\\s\\S]*?)<\/SimpleData>`, 'i');
        const found = block.match(dataRe) || block.match(simpleRe);
        if (found) return stripKmlText(found[1]);
    }
    const desc = stripKmlText(block.match(/<description[^>]*>([\s\S]*?)<\/description>/i)?.[1] || '');
    if (desc) {
        for (const rawName of names) {
            const re = new RegExp(`${escapeRegExp(rawName)}\\s*[:=]\\s*([^,;|\\n]+)`, 'i');
            const found = desc.match(re);
            if (found) return found[1].trim();
        }
    }
    return '';
}
function kmlNumberField(block, names=[]) {
    const v = kmlField(block, names);
    if (v === '' || v === null || v === undefined) return null;
    const cleaned = String(v).replace(/[^0-9.-]/g, '');
    if (!cleaned) return null;
    const n = Number(cleaned);
    return Number.isFinite(n) ? n : null;
}

function parseKmlPoints(kmlText='') {
    const text = String(kmlText || '');
    const points = [];
    const placemarkRegex = /<Placemark[\s\S]*?<\/Placemark>/gi;
    let m;
    while ((m = placemarkRegex.exec(text))) {
        const block = m[0];
        const name = (block.match(/<name[^>]*>([\s\S]*?)<\/name>/i)?.[1] || 'Titik Jaringan').replace(/<!\[CDATA\[|\]\]>/g,'').trim();
        const coord = block.match(/<coordinates[^>]*>\s*([^<]+)\s*<\/coordinates>/i)?.[1];
        if (!coord) continue;
        const first = coord.trim().split(/\s+/)[0].split(',');
        const lon = Number(first[0]);
        const lat = Number(first[1]);
        if (!Number.isFinite(lat) || !Number.isFinite(lon)) continue;
        let tipe = /fat/i.test(name) ? 'FAT' : (/odp/i.test(name) ? 'ODP' : (/tiang/i.test(name) ? 'TIANG' : 'POINT'));
        const total_ports = kmlNumberField(block, ['jumlah_port','jumlah port','total_port','total port','port_total','ports','port']);
        const ports_used = kmlNumberField(block, ['port_terpakai','port terpakai','used_port','used ports','terpakai']);
        const ports_available = kmlNumberField(block, ['port_tersedia','port tersedia','available_port','available ports','tersedia']);
        const status_port = (kmlField(block, ['status','status_port','status port']) || '').toLowerCase();
        points.push({ nama: name.slice(0, 120), tipe, latitude: lat, longitude: lon, total_ports, ports_used, ports_available, status_port, raw: block.slice(0, 2000) });
    }
    return points;
}
function getKmlTextFromUpload(file) {
    if (!file) return '';
    const ext = (file.originalname.split('.').pop() || '').toLowerCase();
    if (ext === 'kmz') {
        const zip = new AdmZip(file.buffer);
        const entry = zip.getEntries().find(e => /\.kml$/i.test(e.entryName));
        if (!entry) throw new Error('KMZ tidak berisi file KML');
        if (entry.header && entry.header.size > MAP_UPLOAD_MAX_MB * 1024 * 1024) {
            throw new Error(`Isi KML di dalam KMZ terlalu besar. Maksimal ${MAP_UPLOAD_MAX_MB}MB setelah diekstrak.`);
        }
        return entry.getData().toString('utf8');
    }
    return file.buffer.toString('utf8');
}
async function getNearestNetworkPoints(lat, lng, limit=5) {
    if (lat === null || lng === null || lat === undefined || lng === undefined) return [];
    const res = await pool.query(`SELECT * FROM network_points WHERE aktif IS DISTINCT FROM FALSE AND latitude IS NOT NULL AND longitude IS NOT NULL`);
    return res.rows
        .map(p => ({...p, distance_m: haversineMeters(Number(lat), Number(lng), Number(p.latitude), Number(p.longitude))}))
        .filter(p => p.distance_m !== null)
        .sort((a,b) => a.distance_m - b.distance_m)
        .slice(0, limit)
        .map(p => ({...p, distance_label: formatMeters(p.distance_m)}));
}
async function nextSequenceCode(sequenceName, prefix) {
    try {
        const r = await pool.query('SELECT nextval($1::regclass) AS no', [sequenceName]);
        return `${prefix}-${String(r.rows[0].no).padStart(6, '0')}`;
    } catch (_) {
        return null;
    }
}
async function generateProspectCode() {
    const fromSeq = await nextSequenceCode('starlite_prospect_seq', 'PROS');
    if (fromSeq) return fromSeq;
    const r = await pool.query(`SELECT COALESCE(MAX((regexp_match(kode_prospect, '^PROS-([0-9]{6})$'))[1]::int), 0) AS max_no FROM prospects WHERE kode_prospect ~ '^PROS-[0-9]{6}$'`);
    let next = Number(r.rows[0]?.max_no || 0) + 1;
    for (let i=0; i<30; i++, next++) {
        const kode = 'PROS-' + String(next).padStart(6, '0');
        const cek = await pool.query('SELECT id FROM prospects WHERE kode_prospect=$1', [kode]);
        if (!cek.rows.length) return kode;
    }
    return 'PROS-' + Date.now();
}
async function generateCustomerInternalCode() {
    const fromSeq = await nextSequenceCode('starlite_customer_seq', 'CUST');
    if (fromSeq) return fromSeq;
    const r = await pool.query(`SELECT COALESCE(MAX((regexp_match(id_vryx, '^CUST-([0-9]{6})$'))[1]::int), 0) AS max_no FROM pelanggan WHERE id_vryx ~ '^CUST-[0-9]{6}$'`);
    let next = Number(r.rows[0]?.max_no || 0) + 1;
    for (let i=0; i<30; i++, next++) {
        const kode = 'CUST-' + String(next).padStart(6, '0');
        const cek = await pool.query('SELECT id_vryx FROM pelanggan WHERE id_vryx=$1', [kode]);
        if (!cek.rows.length) return kode;
    }
    return 'CUST-' + Date.now();
}
async function generateOrderCode() {
    const fromSeq = await nextSequenceCode('starlite_work_order_seq', 'WO');
    if (fromSeq) return fromSeq;
    const r = await pool.query(`SELECT COALESCE(MAX((regexp_match(kode_order, '^WO-([0-9]{6})$'))[1]::int), 0) AS max_no FROM installation_orders WHERE kode_order ~ '^WO-[0-9]{6}$'`);
    let next = Number(r.rows[0]?.max_no || 0) + 1;
    for (let i=0; i<30; i++, next++) {
        const kode = 'WO-' + String(next).padStart(6, '0');
        const cek = await pool.query('SELECT id FROM installation_orders WHERE kode_order=$1', [kode]);
        if (!cek.rows.length) return kode;
    }
    return 'WO-' + Date.now();
}
function prospectStatusLabel(s='BARU') {
    const map = { BARU:'Baru', VALIDASI:'Validasi', SIAP_PASANG:'Siap Pasang', DIJADWALKAN:'Dijadwalkan', DIKIRIM_TEKNISI:'Dikirim ke Teknisi', PROSES_PASANG:'Proses Pasang', MENUNGGU_AKTIVASI:'Menunggu Aktivasi', AKTIF:'Aktif', PENDING:'Pending', GAGAL_PASANG:'Gagal Pasang', BATAL:'Batal' };
    return map[s] || s;
}
function orderStatusLabel(s='OPEN') {
    const map = { OPEN:'Open', DIKIRIM:'Dikirim', DITERIMA:'Diterima', JALAN:'Dalam Perjalanan', ON_SITE:'On Site', PROSES:'Proses', MENUNGGU_AKTIVASI:'Menunggu Aktivasi', SELESAI:'Selesai', ESKALASI:'Eskalasi', BATAL:'Batal' };
    return map[s] || s;
}
function prospectStatusFromOrderStatus(status='OPEN') {
    const st = String(status || '').toUpperCase();
    if (st === 'SELESAI' || st === 'MENUNGGU_AKTIVASI') return 'MENUNGGU_AKTIVASI';
    if (st === 'BATAL') return 'BATAL';
    if (st === 'ESKALASI') return 'GAGAL_PASANG';
    if (['DIKIRIM','DITERIMA','JALAN','ON_SITE','PROSES'].includes(st)) return 'PROSES_PASANG';
    return 'SIAP_PASANG';
}
function isActiveOrderStatus(status='OPEN') {
    return !['SELESAI','BATAL'].includes(String(status || '').toUpperCase());
}
async function notifyNewProspect(prospect) {
    const text = `Calon pelanggan baru masuk.\n\nKode: ${prospect.kode_prospect}\nNama: ${prospect.nama}\nHP: ${prospect.no_hp || '-'}\nPaket: ${prospect.paket_layanan || '-'}\nArea: ${prospect.area || '-'}\nSales: ${prospect.created_by || '-'}`;
    await createDashboardNotification({ tipe:'prospect_new', title:'👤 Calon pelanggan baru', message:text, url:`/admin/calon-pelanggan/${prospect.id}`, targetRole:'admin', metadata:{ prospect_id: prospect.id } });
}
async function notifyInstallationAssigned(order, prospect, tech) {
    const openUrl = `${process.env.APP_URL || ''}/admin/pemasangan/${order.id}`;
    const html = `🧰 <b>Order Pemasangan ${telegramSafe(APP_NAME)}</b>\n\nOrder: <b>${telegramSafe(order.kode_order)}</b>\nProspect: <code>${telegramSafe(prospect.kode_prospect)}</code>\nNama: <b>${telegramSafe(prospect.nama)}</b>\nHP: ${telegramSafe(prospect.no_hp || '-')}\nPaket: ${telegramSafe(prospect.paket_layanan || '-')}\nAlamat: ${telegramSafe(prospect.alamat || '-')}\nMaps: ${telegramSafe(prospect.maps_url || '-')}\nCatatan Sales: ${telegramSafe(prospect.catatan_sales || '-')}\n\nTeknisi cukup lengkapi FAT/ODP, jarak, port, SN ONT, redaman, dan foto ONT.`;
    const keyboard = { inline_keyboard: [[
        { text:'✅ Terima', callback_data:`wo:${order.id}:DITERIMA` },
        { text:'🚗 Jalan', callback_data:`wo:${order.id}:JALAN` }
    ],[
        { text:'📍 On Site', callback_data:`wo:${order.id}:ON_SITE` },
        { text:'✅ Selesai', callback_data:`wo:${order.id}:SELESAI` }
    ],[
        { text:'🌐 Buka Order', url: openUrl || 'https://example.com' }
    ]]};
    if (process.env.TELEGRAM_TECH_GROUP_ID) await sendTelegramNotify(process.env.TELEGRAM_TECH_GROUP_ID, html, 'install_order_group', { reply_markup: keyboard });
    if (tech?.telegram_chat_id) await sendTelegramNotify(tech.telegram_chat_id, html, 'install_order_private', { reply_markup: keyboard });
    if (tech?.no_hp) await sendWhatsAppNotify(tech.no_hp, html.replace(/<[^>]+>/g,''), 'install_order_wa');
    await createDashboardNotification({ tipe:'install_assigned', title:'🧰 Order pemasangan dikirim', message:`${order.kode_order} dikirim ke ${tech?.nama || tech?.username || '-'}`, url:`/admin/pemasangan/${order.id}`, targetRole:'admin', metadata:{ order_id: order.id, prospect_id: prospect.id } });
}
async function updateInstallationStatus(orderId, status, actor='system', catatan='') {
    const res = await pool.query(`UPDATE installation_orders SET status=$1::varchar, updated_at=NOW(), selesai_at=CASE WHEN $1::varchar='SELESAI' THEN NOW() ELSE selesai_at END WHERE id=$2 RETURNING *`, [status, orderId]);
    if (res.rows.length) {
        await pool.query(`INSERT INTO installation_logs (order_id,action,status_baru,changed_by,catatan) VALUES ($1,'status_update',$2,$3,$4)`, [orderId, status, actor, catatan]);
    }
    return res.rows[0] || null;
}
async function validateProspectRecord(db, prospectId, actor='admin', catatan='') {
    const cur = await db.query('SELECT id,kode_prospect,status FROM prospects WHERE id=$1 FOR UPDATE', [prospectId]);
    if (!cur.rows.length) throw new Error('Prospect tidak ditemukan');
    const currentStatus = String(cur.rows[0].status || 'BARU').toUpperCase();
    const keepStatuses = ['DIKIRIM_TEKNISI','PROSES_PASANG','MENUNGGU_AKTIVASI','AKTIF','BATAL','GAGAL_PASANG'];
    const nextStatus = keepStatuses.includes(currentStatus) ? currentStatus : 'VALIDASI';
    const upd = await db.query('UPDATE prospects SET status=$1, updated_at=NOW() WHERE id=$2 RETURNING *', [nextStatus, prospectId]);
    const note = catatan || (nextStatus === currentStatus ? 'Data pelanggan divalidasi admin. Status tidak digeser karena sudah masuk proses pemasangan.' : 'Data pelanggan divalidasi admin.');
    return { prospect: upd.rows[0], nextStatus, currentStatus, note };
}
function normalizePortLabel(raw) {
    return sanitize(raw).toUpperCase().replace(/\s+/g, '');
}
async function syncNetworkPointPortUsage(db, networkPointId) {
    if (!networkPointId) return;
    await db.query(`UPDATE network_points np SET
        ports_used = COALESCE((SELECT COUNT(*)::int FROM network_point_ports npp WHERE npp.network_point_id=np.id AND npp.status IN ('dipakai','reserved')), 0),
        ports_available = CASE WHEN np.total_ports IS NULL THEN np.ports_available ELSE GREATEST(np.total_ports - COALESCE((SELECT COUNT(*)::int FROM network_point_ports npp WHERE npp.network_point_id=np.id AND npp.status IN ('dipakai','reserved')), 0), 0) END,
        status_port = CASE
            WHEN np.status_port='rusak' THEN 'rusak'
            WHEN np.total_ports IS NOT NULL AND GREATEST(np.total_ports - COALESCE((SELECT COUNT(*)::int FROM network_point_ports npp WHERE npp.network_point_id=np.id AND npp.status IN ('dipakai','reserved')), 0), 0) <= 0 THEN 'penuh'
            ELSE 'aktif'
        END
        WHERE np.id=$1`, [networkPointId]);
}
async function reserveNetworkPointPort(db, { orderId, networkPointId, portLabel, actor, idInternal }) {
    const cleanPort = normalizePortLabel(portLabel);
    const oldRows = await db.query('SELECT DISTINCT network_point_id FROM network_point_ports WHERE installation_order_id=$1', [orderId]);
    if (!networkPointId || !cleanPort) {
        await db.query(`UPDATE network_point_ports SET status='tersedia', installation_order_id=NULL, id_internal=NULL, reserved_by=NULL, updated_at=NOW() WHERE installation_order_id=$1`, [orderId]);
        for (const r of oldRows.rows) await syncNetworkPointPortUsage(db, r.network_point_id);
        return;
    }
    const point = await db.query('SELECT id,status_port FROM network_points WHERE id=$1 FOR UPDATE', [networkPointId]);
    if (!point.rows.length) throw new Error('FAT/ODP tidak ditemukan');
    if (point.rows[0].status_port === 'rusak') throw new Error('FAT/ODP sedang rusak');

    await db.query(`UPDATE network_point_ports SET status='tersedia', installation_order_id=NULL, id_internal=NULL, reserved_by=NULL, updated_at=NOW()
        WHERE installation_order_id=$1 AND NOT (network_point_id=$2 AND port_label=$3)`, [orderId, networkPointId, cleanPort]);

    const existing = await db.query(`SELECT * FROM network_point_ports WHERE network_point_id=$1 AND port_label=$2 FOR UPDATE`, [networkPointId, cleanPort]);
    if (existing.rows.length) {
        const row = existing.rows[0];
        if (row.status === 'rusak') throw new Error('Port FAT/ODP ini ditandai rusak');
        if (['dipakai','reserved'].includes(row.status) && row.installation_order_id && Number(row.installation_order_id) !== Number(orderId)) {
            throw new Error(`Port ${cleanPort} sudah dipakai/reserved oleh order lain`);
        }
        await db.query(`UPDATE network_point_ports SET status='dipakai', installation_order_id=$1, id_internal=$2, reserved_by=$3, updated_at=NOW() WHERE id=$4`, [orderId, idInternal || null, actor || null, row.id]);
    } else {
        await db.query(`INSERT INTO network_point_ports (network_point_id,port_label,status,installation_order_id,id_internal,reserved_by)
            VALUES ($1,$2,'dipakai',$3,$4,$5)`, [networkPointId, cleanPort, orderId, idInternal || null, actor || null]);
    }
    for (const r of oldRows.rows) await syncNetworkPointPortUsage(db, r.network_point_id);
    await syncNetworkPointPortUsage(db, networkPointId);
}

function parseOptionalNumber(raw) {
    const value = sanitize(raw).replace(',', '.');
    if (!value) return null;
    if (!/^-?\d+(\.\d+)?$/.test(value)) return null;
    const numberValue = Number(value);
    return Number.isFinite(numberValue) ? numberValue : null;
}
function prioritySanitize(raw) {
    return PRIORITY_OPTIONS.includes(raw) ? raw : 'Medium';
}
function parseStockQty(raw) {
    const value = String(raw || '').replace(',', '.').trim();
    if (!/^\d+(\.\d{1,3})?$/.test(value)) return null;
    const n = Number(value);
    return Number.isFinite(n) && n > 0 ? n : null;
}
function escHtml(v) {
    return String(v ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}
function renderTemplate(text, data={}) {
    return String(text || '').replace(/\{(\w+)\}/g, (_, key) => data[key] ?? '');
}
function formatDateTimeLocal(d) {
    if (!d) return '';
    const dt = new Date(d);
    const pad = n => String(n).padStart(2,'0');
    return `${dt.getFullYear()}-${pad(dt.getMonth()+1)}-${pad(dt.getDate())}T${pad(dt.getHours())}:${pad(dt.getMinutes())}`;
}
function calculateSlaDeadline(priority='Medium') {
    const hours = {
        Low: parseInt(process.env.SLA_LOW_HOURS || '72'),
        Medium: parseInt(process.env.SLA_MEDIUM_HOURS || '48'),
        High: parseInt(process.env.SLA_HIGH_HOURS || '24'),
        Critical: parseInt(process.env.SLA_CRITICAL_HOURS || '6'),
    }[priority] || 48;
    return new Date(Date.now() + hours * 60 * 60 * 1000);
}
function buildNotifData(pl={}, tiket={}, tech={}, extra={}) {
    return {
        app_name: APP_NAME,
        nama: pl.nama || '-',
        id_vryx: pl.id_vryx || tiket.id_vryx || '-',
        no_hp: pl.no_hp || '-',
        email: pl.email || '-',
        alamat: pl.alamat || '-',
        maps_url: pl.maps_url || '-',
        paket_layanan: pl.paket_layanan || '-',
        id_tiket: tiket.id || '-',
        kode_tiket: tiket.kode_tiket || (tiket.id ? `#${tiket.id}` : '-'),
        kategori: tiket.kategori || '-',
        keluhan: String(tiket.keluhan || '').slice(0, 700),
        prioritas: tiket.prioritas || 'Medium',
        status: tiket.status || 'Pending',
        sla_deadline: formatTgl(tiket.sla_deadline) || '-',
        teknisi: tech.nama || tech.username || '-',
        catatan: extra.catatan || '-',
        ...extra,
    };
}
async function getNotifTemplate(tipe, channel, fallbackJudul, fallbackIsi, data={}) {
    try {
        const r = await pool.query('SELECT judul, isi FROM notifikasi_template WHERE tipe=$1 AND channel=$2 AND aktif IS TRUE LIMIT 1', [tipe, channel]);
        if (r.rows.length) {
            return {
                judul: renderTemplate(r.rows[0].judul || fallbackJudul || '', data),
                isi: renderTemplate(r.rows[0].isi || fallbackIsi || '', data),
            };
        }
    } catch (_) {}
    return { judul: renderTemplate(fallbackJudul || '', data), isi: renderTemplate(fallbackIsi || '', data) };
}
async function logActivity(req, action, entityType=null, entityId=null, description='', metadata={}) {
    try {
        await pool.query(
            `INSERT INTO activity_log (actor_user,actor_role,action,entity_type,entity_id,description,ip_address,user_agent,metadata)
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9::jsonb)`,
            [
                req?.session?.adminUser || null,
                req?.session?.adminRole || null,
                action,
                entityType,
                entityId ? String(entityId) : null,
                description,
                req?.ip || null,
                req?.get ? (req.get('user-agent') || null) : null,
                JSON.stringify(metadata || {})
            ]
        );
    } catch (_) {}
}

async function kirimWA(noHp, pesan) {
    try {
        if (!process.env.FONNTE_TOKEN || !noHp) return;
        const nomor = noHp.replace(/\D/g,'').replace(/^0/,'62');
        await axios.post('https://api.fonnte.com/send',
            { target: nomor, message: pesan, countryCode: '62' },
            { headers: { Authorization: process.env.FONNTE_TOKEN } }
        );
    } catch(e) { console.error('[WA]', e.message); }
}
function pesanWA(nama, idVryx, keluhan, status) {
    const emoji = { Pending:'⏳', Proses:'⚙️', Selesai:'✅' };
    return `Halo *${nama}*,\n\nStatus tiket Anda telah diperbarui.\n\n🎫 ID: *${idVryx}*\n📋 Keluhan: ${keluhan.substring(0,80)}${keluhan.length>80?'...':''}\n📌 Status: *${status}* ${emoji[status]||''}\n\n_Starlite Support System_`;
}

// ============================================================
// FIX #6 — Storage: bucket PRIVATE, akses via signed URL
// Bucket "starlite-attachments" → Public: OFF di Supabase Dashboard.
// Admin mendapat signed URL (1 jam). URL publik tidak tersedia.
// ============================================================
async function uploadToStorage(file, refId='file', folder='tiket') {
    const rawExt = (file.originalname.split('.').pop() || 'bin').toLowerCase();
    const ext  = rawExt.replace(/[^a-z0-9]/g, '').slice(0, 10) || 'bin';
    const safeFolder = String(folder).replace(/[^a-z0-9_\/-]/gi,'').toLowerCase() || 'upload';
    const safeRef = String(refId).replace(/[^a-z0-9_-]/gi,'').toLowerCase() || 'file';
    const name = `${safeFolder}/${safeRef}-${Date.now()}.${ext}`;
    const { data, error } = await supabase.storage
        .from(STORAGE_BUCKET)
        .upload(name, file.buffer, { contentType: file.mimetype, upsert: false });
    if (error) throw error;
    return { path: name, name: file.originalname, mime: file.mimetype };
}


function avatarDataUrlToUpload(dataUrl) {
    if (!dataUrl || typeof dataUrl !== 'string') return null;
    const m = dataUrl.match(/^data:(image\/(?:png|jpeg|jpg|webp));base64,([A-Za-z0-9+/=\r\n]+)$/);
    if (!m) throw new Error('Format crop foto profil tidak valid.');
    const mime = m[1] === 'image/jpg' ? 'image/jpeg' : m[1];
    const buffer = Buffer.from(m[2].replace(/\s/g, ''), 'base64');
    if (!buffer.length) throw new Error('Data crop foto profil kosong.');
    if (buffer.length > 5 * 1024 * 1024) throw new Error('Foto profil hasil crop maksimal 5MB.');
    const ext = mime === 'image/webp' ? 'webp' : (mime === 'image/jpeg' ? 'jpg' : 'png');
    return { originalname: `avatar-crop.${ext}`, mimetype: mime, buffer };
}

async function getSignedUrl(storagePath) {
    if (!storagePath) return null;
    const { data, error } = await supabase.storage
        .from(STORAGE_BUCKET)
        .createSignedUrl(storagePath, 3600);
    if (error) return null;
    return data.signedUrl;
}

async function getUserProfileByUsername(username) {
    if (!username) return null;
    const result = await pool.query(
        `SELECT id, username, nama, role, email, no_hp, area, foto_profile_path, foto_profile_name
         FROM users WHERE username=$1 LIMIT 1`,
        [username]
    );
    return result.rows[0] || null;
}

async function getUserAvatarUrl(user) {
    if (!user || !user.foto_profile_path) return null;
    return await getSignedUrl(user.foto_profile_path);
}

function userInitial(userOrName, fallback='U') {
    const value = typeof userOrName === 'string'
        ? userOrName
        : (userOrName?.nama || userOrName?.username || fallback);
    return String(value || fallback).trim().charAt(0).toUpperCase();
}

async function kirimEmailDigest(to, subject, html) {
    const transporter = getTransporter();
    if (!transporter) return;
    await transporter.sendMail({ from: `Starlite System <${process.env.SMTP_USER}>`, to, subject, html });
}

async function logNotification(channel, target, tipe, status, pesan, error=null) {
    try {
        await pool.query(
            'INSERT INTO notifikasi_log (channel,target,tipe,status,pesan,error) VALUES ($1,$2,$3,$4,$5,$6)',
            [channel, target || null, tipe, status, pesan ? String(pesan).slice(0, 1000) : null, error ? String(error).slice(0, 500) : null]
        );
    } catch (_) {}
}

async function createDashboardNotification({ tipe='info', title='Notifikasi', message='', url='/admin', targetRole='admin', targetUser=null, metadata={} }) {
    try {
        await pool.query(
            `INSERT INTO dashboard_notifications (tipe,title,message,url,target_role,target_user,metadata)
             VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb)`,
            [tipe, title, String(message || '').slice(0, 1200), url, targetRole, targetUser, JSON.stringify(metadata || {})]
        );
    } catch(e) { console.error('[DashboardNotification]', e.message); }
}
async function getAdminRecipients() {
    const res = await pool.query(`SELECT username,nama,role,no_hp,telegram_chat_id FROM users WHERE role = ANY($1) AND aktif IS DISTINCT FROM FALSE`, [ADMIN_NOTIFY_ROLES]);
    const wa = new Set(splitList(process.env.ADMIN_NOTIFY_WA));
    const tg = new Set(splitList(process.env.TELEGRAM_ADMIN_CHAT_ID));
    for (const u of res.rows) {
        if (u.no_hp) wa.add(u.no_hp);
        if (u.telegram_chat_id) tg.add(u.telegram_chat_id);
    }
    return { admins: res.rows, wa: [...wa], telegram: [...tg] };
}
async function notifyAdminsNewTicket(pl, tiket, source='tiket_baru') {
    const data = buildNotifData(pl, tiket);
    const title = `🚨 Gangguan baru ${data.kode_tiket}`;
    const plain = `Gangguan baru ${APP_NAME}\n\nTiket: ${data.kode_tiket}\nPelanggan: ${data.nama}\nID: ${data.id_vryx}\nHP: ${data.no_hp}\nKategori: ${data.kategori}\nPrioritas: ${data.prioritas}\nSLA: ${data.sla_deadline}\nAlamat: ${data.alamat}\nMaps: ${data.maps_url}\n\nKeluhan:\n${data.keluhan}`;
    const html = `🚨 <b>Gangguan Baru ${telegramSafe(APP_NAME)}</b>\n\nTiket: <b>${telegramSafe(data.kode_tiket)}</b>\nPelanggan: <b>${telegramSafe(data.nama)}</b>\nID: <code>${telegramSafe(data.id_vryx)}</code>\nHP: ${telegramSafe(data.no_hp)}\nKategori: ${telegramSafe(data.kategori)}\nPrioritas: ${telegramSafe(data.prioritas)}\nSLA: ${telegramSafe(data.sla_deadline)}\nAlamat: ${telegramSafe(data.alamat)}\nMaps: ${telegramSafe(data.maps_url)}\n\nKeluhan:\n${telegramSafe(data.keluhan)}`;
    await createDashboardNotification({ tipe:'gangguan_baru', title, message: plain, url:`/admin/tiket/${tiket.id}`, targetRole:'admin', metadata:{ tiket_id:tiket.id, kode_tiket:tiket.kode_tiket, id_vryx:pl.id_vryx, source } });
    try {
        const rec = await getAdminRecipients();
        for (const no of rec.wa) await sendWhatsAppNotify(no, plain, 'admin_gangguan_baru');
        for (const chatId of rec.telegram) await sendTelegramNotify(chatId, html, 'admin_gangguan_baru');
    } catch(e) { console.error('[NotifyAdminNewTicket]', e.message); }
}
async function notifyAdminsTechnicianRegistration(user) {
    return notifySuperadminsUserRegistration(user);
}
async function notifySuperadminsUserRegistration(user, requestedLabel=null) {
    const roleLabel = requestedLabel || userRoleLabel(user.role);
    const text = `${roleLabel} baru mendaftar lewat Telegram.

Nama: ${user.nama}
Username: ${user.username}
No WA: ${user.no_hp || '-'}
Gmail: ${user.email || '-'}
Area: ${user.area || '-'}
Telegram Chat ID: ${user.telegram_chat_id}

Status: menunggu konfirmasi KULTIVATOR / superadmin.
Buka menu User & Role untuk ACC atau tolak.`;
    await createDashboardNotification({ tipe:'user_daftar_telegram', title:`⏳ ${roleLabel} menunggu ACC`, message:text, url:'/admin/users', targetRole:'superadmin', metadata:{ username:user.username, role:user.role } });
    const rec = await getSuperadminRecipients();
    for (const chatId of rec.telegram) await sendTelegramNotify(chatId, telegramSafe(text), 'user_daftar_telegram');
    for (const no of rec.wa) await sendWhatsAppNotify(no, text, 'user_daftar_telegram');
}
async function sendWhatsAppNotify(noHp, pesan, tipe='general') {
    const target = normalizePhone(noHp);
    if (!process.env.FONNTE_TOKEN || !target) {
        await logNotification('whatsapp', target, tipe, 'skipped', pesan, 'FONNTE_TOKEN/target kosong');
        return false;
    }
    try {
        await axios.post('https://api.fonnte.com/send',
            { target, message: pesan, countryCode: '62' },
            { headers: { Authorization: process.env.FONNTE_TOKEN } }
        );
        await logNotification('whatsapp', target, tipe, 'sent', pesan);
        return true;
    } catch(e) {
        await logNotification('whatsapp', target, tipe, 'failed', pesan, e.message);
        return false;
    }
}
async function sendEmailNotify(to, subject, html, tipe='general') {
    if (!to) return false;
    const transporter = getTransporter();
    if (!transporter) {
        await logNotification('email', to, tipe, 'skipped', subject, 'SMTP belum dikonfigurasi');
        return false;
    }
    try {
        await transporter.sendMail({ from: `${APP_NAME} <${process.env.SMTP_USER}>`, to, subject, html });
        await logNotification('email', to, tipe, 'sent', subject);
        return true;
    } catch(e) {
        await logNotification('email', to, tipe, 'failed', subject, e.message);
        return false;
    }
}
async function sendTelegramNotify(chatId, pesan, tipe='general', options={}) {
    const target = chatId || process.env.TELEGRAM_TECH_GROUP_ID;
    if (!process.env.TELEGRAM_BOT_TOKEN || !target) {
        await logNotification('telegram', target, tipe, 'skipped', pesan, 'TELEGRAM_BOT_TOKEN/chat_id kosong');
        return false;
    }
    try {
        const payload = {
            chat_id: target,
            text: pesan,
            parse_mode: 'HTML',
            disable_web_page_preview: options.disable_web_page_preview ?? false
        };
        if (options.reply_markup) payload.reply_markup = options.reply_markup;
        await axios.post(`https://api.telegram.org/bot${process.env.TELEGRAM_BOT_TOKEN}/sendMessage`, payload);
        await logNotification('telegram', target, tipe, 'sent', pesan);
        return true;
    } catch(e) {
        await logNotification('telegram', target, tipe, 'failed', pesan, e.message);
        return false;
    }
}
function pesanPelangganBaru(pl) {
    return `Halo *${pl.nama}*,\n\nData pelanggan *${APP_NAME}* Anda telah aktif.\n\nID Pelanggan: *${pl.id_vryx}*\nPaket: ${pl.paket_layanan || '-'}\nAlamat: ${pl.alamat || '-'}\n\nSimpan ID ini untuk membuat laporan gangguan.`;
}
function pesanTiketPelanggan(pl, tiket) {
    return `Halo *${pl.nama}*,\n\nLaporan Anda berhasil kami terima.\n\nNomor Tiket: *#${tiket.id}*\nID Pelanggan: *${pl.id_vryx}*\nKategori: ${tiket.kategori || 'Gangguan Internet'}\nPrioritas: *${tiket.prioritas || 'Medium'}*\nStatus: *${tiket.status || 'Pending'}*\n\nTim ${APP_NAME} akan segera menindaklanjuti.`;
}
function pesanTeknisi(tech, pl, tiket) {
    return `🛠️ <b>Order Gangguan ${APP_NAME}</b>\n\nTiket: <b>#${tiket.id}</b>\nPelanggan: <b>${pl.nama}</b>\nID: <code>${pl.id_vryx}</code>\nHP: ${pl.no_hp || '-'}\nKategori: ${tiket.kategori || '-'}\nPrioritas: ${tiket.prioritas || '-'}\nAlamat: ${pl.alamat || '-'}\nMaps: ${pl.maps_url || '-'}\n\nKeluhan:\n${String(tiket.keluhan || '').slice(0,500)}`;
}
async function notifyNewCustomer(pl) {
    const data = buildNotifData(pl);
    const wa = await getNotifTemplate('pelanggan_baru','whatsapp','Data pelanggan Starlite aktif', pesanPelangganBaru(pl), data);
    const em = await getNotifTemplate('pelanggan_baru','email',`Data pelanggan ${APP_NAME} aktif`, `<p>Halo <b>{nama}</b>, data pelanggan <b>{app_name}</b> Anda telah aktif.</p><p>ID Pelanggan: <b>{id_vryx}</b></p>`, data);
    await sendWhatsAppNotify(pl.no_hp, wa.isi, 'pelanggan_baru');
    await sendEmailNotify(pl.email, em.judul, em.isi, 'pelanggan_baru');
}
async function notifyNewTicket(pl, tiket) {
    const data = buildNotifData(pl, tiket);
    const wa = await getNotifTemplate('tiket_baru','whatsapp','Tiket berhasil dibuat', pesanTiketPelanggan(pl, tiket), data);
    const em = await getNotifTemplate('tiket_baru','email', `Tiket ${data.kode_tiket} berhasil dibuat`, `<p>Halo <b>{nama}</b>, tiket <b>{kode_tiket}</b> berhasil dibuat dan sedang menunggu penanganan.</p>`, data);
    await sendWhatsAppNotify(pl.no_hp, wa.isi, 'tiket_baru');
    await sendEmailNotify(pl.email, em.judul, em.isi, 'tiket_baru');
    await notifyAdminsNewTicket(pl, tiket, 'tiket_baru');
}
async function notifyStatusUpdate(pl, tiket, catatan='') {
    const tipe = tiket.status === 'Selesai' ? 'tiket_selesai' : 'status_update';
    const data = buildNotifData(pl, tiket, {}, { catatan });
    const wa = await getNotifTemplate(tipe,'whatsapp','Status tiket diperbarui', pesanWA(pl.nama, pl.id_vryx, tiket.keluhan || '', tiket.status), data);
    await sendWhatsAppNotify(pl.no_hp, wa.isi, tipe);
}

async function getSuperadminRecipients() {
    const res = await pool.query(`SELECT username,nama,role,no_hp,telegram_chat_id FROM users WHERE role='superadmin' AND aktif IS DISTINCT FROM FALSE`);
    const wa = new Set(splitList(process.env.SUPERADMIN_NOTIFY_WA || process.env.ADMIN_NOTIFY_WA || ''));
    const tg = new Set(splitList(process.env.TELEGRAM_SUPERADMIN_CHAT_ID || process.env.TELEGRAM_ADMIN_CHAT_ID || ''));
    for (const u of res.rows) {
        if (u.no_hp) wa.add(u.no_hp);
        if (u.telegram_chat_id) tg.add(u.telegram_chat_id);
    }
    return { users: res.rows, wa: [...wa], telegram: [...tg] };
}
async function notifyWarehouseSuperadmin({ movement, item, actor, lowStock=false }) {
    try {
        const tipeLabel = movement.tipe === 'masuk' ? 'Barang Masuk' : movement.tipe === 'keluar' ? 'Barang Keluar' : 'Adjustment Stok';
        const title = `${movement.tipe === 'masuk' ? '📥' : movement.tipe === 'keluar' ? '📤' : '⚙️'} ${tipeLabel} Warehouse`;
        const msg = `${tipeLabel} - ${APP_NAME}\n\nBarang: ${item.nama_barang} (${item.kode_barang})\nJumlah: ${movement.jumlah} ${item.satuan || ''}\nStok: ${movement.stok_sebelum} → ${movement.stok_sesudah}\nOleh: ${actor || '-'}\nReferensi: ${movement.referensi_tiket || movement.referensi || '-'}\nCatatan: ${movement.catatan || '-'}${lowStock ? `\n\n⚠️ Stok menipis. Minimum: ${item.minimum_stok}, sisa: ${movement.stok_sesudah}` : ''}`;
        await createDashboardNotification({
            tipe: lowStock ? 'warehouse_low_stock' : `warehouse_${movement.tipe}`,
            title,
            message: msg,
            url:'/admin/warehouse',
            targetRole:'superadmin',
            metadata:{ item_id:item.id, movement_id:movement.id, lowStock }
        });
        const notifType = lowStock ? 'warehouse_low_stock' : `warehouse_${movement.tipe}`;
        const tplData = {
            app_name: APP_NAME,
            nama_barang: item.nama_barang,
            kode_barang: item.kode_barang,
            jumlah: movement.jumlah,
            satuan: item.satuan || '',
            stok_sebelum: movement.stok_sebelum,
            stok_sesudah: movement.stok_sesudah,
            minimum_stok: item.minimum_stok || 0,
            actor: actor || '-',
            tujuan: movement.tujuan || '-',
            teknisi: movement.teknisi_username || '-',
            kode_tiket: movement.referensi_tiket || (movement.tiket_id ? `#${movement.tiket_id}` : '-'),
            no_invoice: movement.no_invoice || '-',
            no_surat_jalan: movement.no_surat_jalan || '-',
            catatan: movement.catatan || '-'
        };
        const waTpl = await getNotifTemplate(notifType, 'whatsapp', title, msg, tplData);
        const tgTpl = await getNotifTemplate(notifType, 'telegram', title, telegramSafe(msg), tplData);
        const rec = await getSuperadminRecipients();
        for (const no of rec.wa) await sendWhatsAppNotify(no, waTpl.isi, notifType);
        for (const chatId of rec.telegram) await sendTelegramNotify(chatId, tgTpl.isi, notifType);
    } catch(e) { console.error('[WarehouseNotify]', e.message); }
}

async function notifyTechnicianAssigned(tech, pl, tiket) {
    const data = buildNotifData(pl, tiket, tech);
    const tg = await getNotifTemplate('assign_teknisi','telegram','Order gangguan baru', pesanTeknisi(tech, pl, tiket), data);
    const wa = await getNotifTemplate('assign_teknisi','whatsapp','Order gangguan baru', pesanTeknisi(tech, pl, tiket).replace(/<[^>]+>/g,''), data);
    const keyboard = {
        inline_keyboard: [[
            { text:'✅ Terima', callback_data:`st:${tiket.id}:Proses` },
            { text:'🚗 Jalan', callback_data:`st:${tiket.id}:Dalam Perjalanan` }
        ],[
            { text:'📍 On Site', callback_data:`st:${tiket.id}:On Site` },
            { text:'✅ Selesai', callback_data:`st:${tiket.id}:Selesai` }
        ],[
            { text:'⚠️ Eskalasi', callback_data:`st:${tiket.id}:Eskalasi` }
        ]]
    };
    // Kirim order ke grup teknisi dan juga ke teknisi pribadi jika Chat ID tersedia.
    if (process.env.TELEGRAM_TECH_GROUP_ID) await sendTelegramNotify(process.env.TELEGRAM_TECH_GROUP_ID, tg.isi, 'assign_teknisi_group', { reply_markup: keyboard });
    if (tech?.telegram_chat_id) await sendTelegramNotify(tech.telegram_chat_id, tg.isi, 'assign_teknisi_pribadi', { reply_markup: keyboard });
    if (tech?.no_hp) await sendWhatsAppNotify(tech.no_hp, wa.isi.replace(/<[^>]+>/g,''), 'assign_teknisi');
    await createDashboardNotification({ tipe:'assign_teknisi', title:`🛠️ Order dikirim ke teknisi`, message:`${data.kode_tiket} dikirim ke ${data.teknisi}.`, url:`/admin/tiket/${tiket.id}`, targetRole:'admin', metadata:{ tiket_id:tiket.id, teknisi:tech?.username } });
}

// ============================================================
// PWA ROUTES
// ============================================================
app.get('/manifest.webmanifest', (req, res) => {
    res.type('application/manifest+json').sendFile(path.join(__dirname, 'public', 'manifest.webmanifest'));
});
app.get('/service-worker.js', (req, res) => {
    res.type('application/javascript').sendFile(path.join(__dirname, 'public', 'service-worker.js'));
});

// ============================================================
// PUBLIC ROUTES
// ============================================================
app.get('/', (req, res) => {
    res.render('index', { pesan:null, error:null, tiketData:null, cekId:null });
});

// v8.1 — Form publik gangguan: menerima ID internal PROS/CUST atau ID resmi STL.
app.post('/lapor', publicLimiter, [
    body('id_vryx').trim().notEmpty().withMessage('ID pelanggan wajib diisi'),
    body('keluhan').trim().isLength({ min: 10 }).withMessage('Keluhan minimal 10 karakter'),
    body('no_hp').trim().notEmpty().withMessage('Nomor HP wajib diisi'),
    body('prioritas').optional().isIn(PRIORITY_OPTIONS)
], async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty())
        return res.render('index', { error:'Mohon isi semua field dengan benar (min. 10 karakter).', pesan:null, tiketData:null, cekId:null });

    const { keluhan, prioritas, no_hp } = req.body;
    const lookupId = normalizeCustomerLookup(req.body.id_vryx);
    if (!lookupId || !isValidCustomerLookup(lookupId)) {
        return res.render('index', { error:'Format ID tidak valid. Gunakan PROS-000001, CUST-000001, atau STL-xxxxx.', pesan:null, tiketData:null, cekId:lookupId });
    }
    try {
        const pelanggan = await findCustomerByLookup(lookupId, no_hp);
        if (!pelanggan)
            return res.render('index', { error:'ID pelanggan atau nomor HP tidak cocok.', pesan:null, tiketData:null, cekId:lookupId });

        const prio = prioritySanitize(prioritas || 'Medium');
        const result = await pool.query(
            `INSERT INTO pengaduan (id_vryx, keluhan, prioritas, kategori, channel, kode_tiket, sla_deadline)
             VALUES ($1,$2,$3,$4,'pelanggan',$5,$6) RETURNING *`,
            [pelanggan.id_vryx, sanitize(keluhan), prio, req.body.kategori || 'Gangguan Internet', 'ST-' + Date.now().toString().slice(-8), calculateSlaDeadline(prio)]
        );
        await pool.query('INSERT INTO tiket_log (tiket_id,action,status_lama,status_baru,changed_by,catatan) VALUES ($1,$2,$3,$4,$5,$6)', [result.rows[0].id,'create_public',null,result.rows[0].status,'pelanggan',`Tiket dibuat dari halaman publik. Lookup: ${lookupId}`]);
        await logActivity(req, 'create_public_ticket', 'tiket', result.rows[0].id, `Tiket publik dibuat oleh ${pelanggan.id_vryx}`, { lookup_id: lookupId, id_vryx: pelanggan.id_vryx });
        await notifyNewTicket(pelanggan, result.rows[0]);
        res.render('index', { pesan:`Laporan berhasil dikirim! Nomor tiket: #${result.rows[0].id}`, error:null, tiketData:null, cekId:null });
    } catch(e) {
        console.error(e);
        res.render('index', { error:'Terjadi kesalahan sistem.', pesan:null, tiketData:null, cekId:lookupId });
    }
});

// v8.1 — Cek status publik juga memakai ID internal/resmi fleksibel.
app.post('/cek-status', publicLimiter, async (req, res) => {
    const lookupId = normalizeCustomerLookup(req.body.id_vryx || '');
    const phoneNorm = normalizePhone(req.body.no_hp || '');

    if (!lookupId || !isValidCustomerLookup(lookupId) || !phoneNorm) {
        return res.render('index', { error:'Format ID/nomor HP tidak valid. Contoh: PROS-000001, CUST-000001, atau STL-123456 + 08xxxx.', pesan:null, tiketData:null, cekId:lookupId });
    }

    try {
        const pelanggan = await findCustomerByLookup(lookupId, req.body.no_hp || '');
        if (!pelanggan) return res.render('index', { error:'ID pelanggan atau nomor HP tidak cocok.', pesan:null, tiketData:null, cekId:lookupId });
        const result = await pool.query(
            `SELECT p.id, p.kode_tiket, p.keluhan, p.status, p.prioritas, p.tanggal, p.sla_deadline
             FROM pengaduan p
             WHERE p.id_vryx=$1
             ORDER BY p.tanggal DESC LIMIT 3`,
            [pelanggan.id_vryx]
        );
        if (result.rows.length === 0)
            return res.render('index', { error:'Tidak ada tiket untuk ID ini.', pesan:null, tiketData:null, cekId:lookupId });

        const tiketData = result.rows.map(t => ({
            ...t,
            tanggal: formatTgl(t.tanggal),
            sla_status: slaWarning(t.sla_deadline, t.status),
            keluhan: t.keluhan.length > 120 ? t.keluhan.substring(0,120) + '...' : t.keluhan,
        }));
        res.render('index', { pesan:null, error:null, tiketData, cekId:pelanggan.id_vryx });
    } catch(e) { console.error(e); res.render('index', { error:'Gagal cek status.', pesan:null, tiketData:null, cekId:lookupId }); }
});

// ============================================================
// ADMIN AUTH
// ============================================================
app.get('/admin/login', csrfProtection, (req, res) => {
    if (req.session?.isAdmin) return res.redirect('/admin');
    res.render('login', { error:null, csrfToken: req.csrfToken() });
});

// FIX #2 — Selalu pass csrfToken ke view saat login gagal
app.post('/admin/login', loginLimiter, csrfProtection, async (req, res) => {
    const renderError = (msg) => res.render('login', { error: msg, csrfToken: req.csrfToken() });
    const { username, password } = req.body;
    try {
        const dbUser = await pool.query('SELECT * FROM users WHERE username=$1', [username]);
        if (dbUser.rows.length > 0) {
            const user = dbUser.rows[0];
            if (user.aktif === false) return renderError('Akun belum aktif / masih menunggu ACC superadmin.');
            const valid = await bcrypt.compare(password, user.password);
            if (!valid) return renderError('Username atau password salah.');
            req.session.isAdmin   = true;
            req.session.adminUser = user.username;
            req.session.adminNama = user.nama || user.username;
            req.session.adminRole = user.role;
            req.session.adminId   = user.id;
            return res.redirect('/admin');
        }
        const envUser = process.env.ADMIN_USERNAME || 'admin';
        const envHash = process.env.ADMIN_PASSWORD_HASH;
        if (username === envUser && envHash) {
            const valid = await bcrypt.compare(password, envHash);
            if (!valid) return renderError('Username atau password salah.');
            req.session.isAdmin   = true;
            req.session.adminUser = username;
            req.session.adminNama = 'Administrator';
            req.session.adminRole = 'superadmin';
            return res.redirect('/admin');
        }
        return renderError('Username atau password salah.');
    } catch(e) {
    console.error('LOGIN ERROR:', e);
    renderError('Terjadi kesalahan sistem.');
}
});

// ============================================================
// ADMIN CSRF GLOBAL
// Semua route /admin setelah login dilindungi CSRF dan mendapatkan
// res.locals.csrfToken agar semua form admin bisa mengirim token.
// ============================================================
app.use('/admin', (req, res, next) => {
    if (req.path === '/login') return next();
    return csrfProtection(req, res, () => {
        res.locals.csrfToken = req.csrfToken();
        next();
    });
});

app.use('/admin', async (req, res, next) => {
    try {
        if (req.session?.isAdmin) {
            const q = await pool.query(`SELECT COUNT(*)::int AS unread FROM dashboard_notifications WHERE is_read IS FALSE AND (target_user=$1 OR target_user IS NULL)`, [req.session.adminUser || null]);
            res.locals.adminNotifUnread = q.rows[0]?.unread || 0;
        }
    } catch (_) { res.locals.adminNotifUnread = 0; }
    next();
});

app.post('/admin/logout', requireAdmin, (req, res) => {
    req.session.destroy(() => res.redirect('/admin/login'));
});

// ============================================================
// FIELD APP — SALES & TEKNISI MOBILE UI
// Tampilan lapangan dibuat terpisah dari admin dashboard.
// ============================================================

async function renderFieldProfile(req, res, roleType, error=null, pesan=null) {
    const isTeknisi = roleType === 'teknisi';
    let userProfile = null;
    let avatarUrl = null;
    try {
        userProfile = await getUserProfileByUsername(req.session.adminUser);
        avatarUrl = await getUserAvatarUrl(userProfile);
    } catch(e) {
        console.error('FIELD PROFILE LOAD ERROR:', e.message);
    }
    res.render('field-profile', {
        page: isTeknisi ? 'teknisi-profile' : 'sales-profile',
        adminUser: req.session.adminUser,
        adminNama: req.session.adminNama,
        adminRole: req.session.adminRole,
        roleLabel: isTeknisi ? 'Teknisi' : 'Sales',
        homeUrl: isTeknisi ? '/teknisi/home' : '/sales/home',
        profileAction: isTeknisi ? '/teknisi/profil/ganti-password' : '/sales/profil/ganti-password',
        updateAction: isTeknisi ? '/teknisi/profil/update' : '/sales/profil/update',
        userProfile,
        avatarUrl,
        userInitial: userInitial(userProfile || req.session.adminNama || req.session.adminUser),
        error,
        pesan,
        csrfToken: req.csrfToken()
    });
}

async function handleFieldProfileUpdate(req, res, roleType) {
    const { nama, email, no_hp, area, hapus_foto, avatar_cropped_data } = req.body;
    try {
        const user = await getUserProfileByUsername(req.session.adminUser);
        if (!user) return await renderFieldProfile(req, res, roleType, 'Akun tidak ditemukan di database.', null);

        let fotoPath = user.foto_profile_path || null;
        let fotoName = user.foto_profile_name || null;
        if (hapus_foto === '1') {
            fotoPath = null;
            fotoName = null;
        }
        const croppedAvatar = avatarDataUrlToUpload(avatar_cropped_data);
        if (croppedAvatar || req.file) {
            const up = await uploadToStorage(croppedAvatar || req.file, `user-${user.id}`, 'avatars');
            fotoPath = up.path;
            fotoName = up.name;
        }

        await pool.query(
            `UPDATE users
             SET nama=$1, email=$2, no_hp=$3, area=$4, foto_profile_path=$5, foto_profile_name=$6
             WHERE username=$7`,
            [sanitize(nama || user.nama || user.username), sanitize(email || ''), sanitize(no_hp || ''), sanitize(area || ''), fotoPath, fotoName, req.session.adminUser]
        );
        req.session.adminNama = sanitize(nama || user.nama || user.username);
        await logActivity(req, 'update_own_profile', 'users', String(user.id), `User ${req.session.adminUser} memperbarui profil`, { role: roleType, avatar_updated: !!(avatar_cropped_data || req.file), avatar_removed: hapus_foto === '1' });
        return await renderFieldProfile(req, res, roleType, null, 'Profil berhasil diperbarui.');
    } catch(e) {
        console.error('FIELD PROFILE UPDATE ERROR:', e);
        return await renderFieldProfile(req, res, roleType, 'Gagal memperbarui profil.', null);
    }
}

async function handleFieldPasswordChange(req, res, roleType) {
    const { password_lama, password_baru, password_konfirm } = req.body;
    if (password_baru !== password_konfirm) return await renderFieldProfile(req, res, roleType, 'Konfirmasi password tidak cocok.', null);
    if (!password_baru || password_baru.length < 8) return await renderFieldProfile(req, res, roleType, 'Password minimal 8 karakter.', null);
    try {
        const userRes = await pool.query('SELECT * FROM users WHERE username=$1', [req.session.adminUser]);
        if (!userRes.rows.length) return await renderFieldProfile(req, res, roleType, 'Akun tidak ditemukan di database.', null);
        const valid = await bcrypt.compare(password_lama, userRes.rows[0].password);
        if (!valid) return await renderFieldProfile(req, res, roleType, 'Password lama salah.', null);
        await pool.query('UPDATE users SET password=$1 WHERE id=$2', [await bcrypt.hash(password_baru, 12), userRes.rows[0].id]);
        return await renderFieldProfile(req, res, roleType, null, 'Password berhasil diubah.');
    } catch(e) {
        console.error('FIELD PROFILE PASSWORD ERROR:', e);
        return await renderFieldProfile(req, res, roleType, 'Terjadi kesalahan sistem.', null);
    }
}

app.get('/sales', requireSalesRole, (req, res) => res.redirect('/sales/home'));
app.get('/teknisi', requireTechnisiRole, (req, res) => res.redirect('/teknisi/home'));

app.get('/sales/profil', requireSalesRole, csrfProtection, async (req, res) => renderFieldProfile(req, res, 'sales'));
app.post('/sales/profil/update', requireSalesRole, csrfProtection, upload.single('foto_profile'), async (req, res) => handleFieldProfileUpdate(req, res, 'sales'));
app.post('/sales/profil/ganti-password', requireSalesRole, csrfProtection, async (req, res) => handleFieldPasswordChange(req, res, 'sales'));
app.get('/teknisi/profil', requireTechnisiRole, csrfProtection, async (req, res) => renderFieldProfile(req, res, 'teknisi'));
app.post('/teknisi/profil/update', requireTechnisiRole, csrfProtection, upload.single('foto_profile'), async (req, res) => handleFieldProfileUpdate(req, res, 'teknisi'));
app.post('/teknisi/profil/ganti-password', requireTechnisiRole, csrfProtection, async (req, res) => handleFieldPasswordChange(req, res, 'teknisi'));


app.get('/sales/home', requireSalesRole, csrfProtection, async (req, res) => {
    try {
        const user = req.session.adminUser;
        const [statsRes, orderStatsRes, recentRes, followRes] = await Promise.all([
            pool.query(`
                SELECT COUNT(*)::int AS total,
                    COUNT(*) FILTER (WHERE created_at >= date_trunc('month', NOW()))::int AS bulan_ini,
                    COUNT(*) FILTER (WHERE status IN ('BARU','VALIDASI','PENDING'))::int AS follow_up,
                    COUNT(*) FILTER (WHERE status IN ('SIAP_PASANG','DIJADWALKAN','DIKIRIM_TEKNISI','PROSES_PASANG','MENUNGGU_AKTIVASI'))::int AS proses,
                    COUNT(*) FILTER (WHERE status='AKTIF')::int AS aktif
                FROM prospects WHERE created_by=$1
            `, [user]),
            pool.query(`
                SELECT COUNT(*)::int AS total,
                    COUNT(*) FILTER (WHERE io.status NOT IN ('SELESAI','BATAL'))::int AS aktif,
                    COUNT(*) FILTER (WHERE io.status='SELESAI')::int AS selesai
                FROM installation_orders io JOIN prospects p ON p.id=io.prospect_id
                WHERE p.created_by=$1
            `, [user]),
            pool.query(`
                SELECT p.*, io.kode_order, io.status AS order_status
                FROM prospects p
                LEFT JOIN LATERAL (SELECT kode_order,status FROM installation_orders WHERE prospect_id=p.id ORDER BY created_at DESC LIMIT 1) io ON TRUE
                WHERE p.created_by=$1 ORDER BY p.created_at DESC LIMIT 6
            `, [user]),
            pool.query(`
                SELECT p.*, io.kode_order, io.status AS order_status
                FROM prospects p
                LEFT JOIN LATERAL (SELECT kode_order,status FROM installation_orders WHERE prospect_id=p.id ORDER BY created_at DESC LIMIT 1) io ON TRUE
                WHERE p.created_by=$1 AND p.status IN ('BARU','VALIDASI','PENDING','SIAP_PASANG')
                ORDER BY p.created_at DESC LIMIT 5
            `, [user])
        ]);
        res.render('sales-home', { page:'sales-home', adminUser:user, adminNama:req.session.adminNama, adminRole:req.session.adminRole,
            stats:statsRes.rows[0] || {}, orderStats:orderStatsRes.rows[0] || {}, recent:recentRes.rows, followUp:followRes.rows,
            prospectStatusLabel, orderStatusLabel, formatTgl, formatRupiah, csrfToken:req.csrfToken() });
    } catch(e) { console.error(e); res.status(500).send('Gagal memuat Sales App.'); }
});

app.get('/sales/prospects', requireSalesRole, csrfProtection, async (req, res) => {
    try {
        const user = req.session.adminUser;
        const status = req.query.status || '';
        let where = 'p.created_by=$1';
        const params = [user];
        if (status) { params.push(status); where += ` AND p.status=$${params.length}`; }
        const prospects = await pool.query(`
            SELECT p.*, io.kode_order, io.status AS order_status
            FROM prospects p
            LEFT JOIN LATERAL (SELECT kode_order,status FROM installation_orders WHERE prospect_id=p.id ORDER BY created_at DESC LIMIT 1) io ON TRUE
            WHERE ${where} ORDER BY p.created_at DESC LIMIT 60
        `, params);
        res.render('sales-prospects', { page:'sales-prospects', adminUser:user, adminNama:req.session.adminNama, adminRole:req.session.adminRole,
            prospects:prospects.rows, status, prospectStatusLabel, orderStatusLabel, formatTgl, formatRupiah,
            csrfToken:req.csrfToken(), pesan:req.query.pesan||null, error:req.query.error||null });
    } catch(e) { console.error(e); res.status(500).send('Gagal memuat calon pelanggan sales.'); }
});

app.get('/sales/prospect/new', requireSalesRole, csrfProtection, (req, res) => {
    res.render('sales-new-prospect', { page:'sales-new', adminUser:req.session.adminUser, adminNama:req.session.adminNama, adminRole:req.session.adminRole,
        csrfToken:req.csrfToken(), paketDefaultLabel, pesan:req.query.pesan||null, error:req.query.error||null });
});

app.get('/teknisi/home', requireTechnisiRole, csrfProtection, async (req, res) => {
    try {
        const user = req.session.adminUser;
        const [orderStatsRes, ticketStatsRes, ordersRes, ticketsRes, materialRes] = await Promise.all([
            pool.query(`
                SELECT COUNT(*)::int AS total,
                    COUNT(*) FILTER (WHERE status NOT IN ('SELESAI','BATAL'))::int AS aktif,
                    COUNT(*) FILTER (WHERE status IN ('DIKIRIM','DITERIMA','JALAN','ON_SITE','PROSES'))::int AS proses,
                    COUNT(*) FILTER (WHERE status='SELESAI' AND selesai_at::date = CURRENT_DATE)::int AS selesai_hari_ini
                FROM installation_orders WHERE assigned_to=$1
            `, [user]),
            pool.query(`
                SELECT COUNT(*)::int AS total,
                    COUNT(*) FILTER (WHERE status NOT IN ('Selesai','Dibatalkan'))::int AS aktif,
                    COUNT(*) FILTER (WHERE status IN ('Dalam Perjalanan','On Site','Proses'))::int AS proses,
                    COUNT(*) FILTER (WHERE status='Selesai' AND resolved_at::date = CURRENT_DATE)::int AS selesai_hari_ini
                FROM pengaduan WHERE assigned_to=$1
            `, [user]),
            pool.query(`
                SELECT io.*, p.kode_prospect,p.nama,p.no_hp,p.alamat,p.maps_url,p.latitude,p.longitude,p.area,p.paket_layanan,p.harga_bulanan
                FROM installation_orders io JOIN prospects p ON p.id=io.prospect_id
                WHERE io.assigned_to=$1 AND io.status NOT IN ('SELESAI','BATAL')
                ORDER BY io.jadwal_pemasangan NULLS LAST, io.created_at DESC LIMIT 5
            `, [user]),
            pool.query(`
                SELECT t.id,t.kode_tiket,t.status,t.prioritas,t.keluhan,t.tanggal,t.sla_deadline,
                       pl.id_vryx,pl.nama,pl.no_hp,pl.alamat,pl.maps_url,pl.latitude,pl.longitude
                FROM pengaduan t LEFT JOIN pelanggan pl ON pl.id_vryx=t.id_vryx
                WHERE t.assigned_to=$1 AND t.status NOT IN ('Selesai','Dibatalkan')
                ORDER BY CASE t.prioritas WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 ELSE 4 END, t.tanggal DESC LIMIT 5
            `, [user]),
            pool.query(`SELECT COUNT(*)::int AS total, COALESCE(SUM(jumlah),0)::numeric AS jumlah FROM inventory_movements WHERE teknisi_username=$1 AND created_at >= date_trunc('month', NOW())`, [user])
        ]);
        res.render('teknisi-home', { page:'teknisi-home', adminUser:user, adminNama:req.session.adminNama, adminRole:req.session.adminRole,
            orderStats:orderStatsRes.rows[0] || {}, ticketStats:ticketStatsRes.rows[0] || {}, orders:ordersRes.rows, tickets:ticketsRes.rows,
            materialStats:materialRes.rows[0] || {}, orderStatusLabel, formatTgl, formatRupiah, csrfToken:req.csrfToken() });
    } catch(e) { console.error(e); res.status(500).send('Gagal memuat Teknisi App.'); }
});

app.get('/teknisi/orders', requireTechnisiRole, csrfProtection, async (req, res) => {
    try {
        const user = req.session.adminUser;
        const status = sanitize(req.query.status || '');
        const mode = sanitize(req.query.mode || (status ? 'custom' : 'aktif'));
        let where = 'io.assigned_to=$1';
        const params = [user];

        const modeStatuses = {
            aktif: ['OPEN','DIKIRIM','DITERIMA','JALAN','ON_SITE','PROSES','MENUNGGU_AKTIVASI','ESKALASI'],
            baru: ['OPEN','DIKIRIM','DITERIMA'],
            proses: ['JALAN','ON_SITE','PROSES','MENUNGGU_AKTIVASI'],
            kendala: ['ESKALASI'],
            selesai: ['SELESAI'],
            batal: ['BATAL']
        };

        if (status) {
            params.push(status);
            where += ` AND io.status=$${params.length}`;
        } else if (mode !== 'semua') {
            const list = modeStatuses[mode] || modeStatuses.aktif;
            params.push(list);
            where += ` AND io.status = ANY($${params.length}::text[])`;
        }

        const [orders, statsRes] = await Promise.all([
            pool.query(`
                SELECT io.*, p.kode_prospect,p.nama,p.no_hp,p.alamat,p.maps_url,p.latitude,p.longitude,p.area,p.paket_layanan,p.harga_bulanan
                FROM installation_orders io JOIN prospects p ON p.id=io.prospect_id
                WHERE ${where}
                ORDER BY
                    CASE
                      WHEN io.status IN ('OPEN','DIKIRIM','DITERIMA') THEN 1
                      WHEN io.status IN ('JALAN','ON_SITE','PROSES','MENUNGGU_AKTIVASI') THEN 2
                      WHEN io.status='ESKALASI' THEN 3
                      WHEN io.status='SELESAI' THEN 4
                      ELSE 5
                    END,
                    io.jadwal_pemasangan NULLS LAST, io.updated_at DESC NULLS LAST, io.created_at DESC
                LIMIT 80
            `, params),
            pool.query(`SELECT io.status, COUNT(*)::int AS total
                        FROM installation_orders io
                        WHERE io.assigned_to=$1
                        GROUP BY io.status`, [user])
        ]);
        const statusCounts = {};
        (statsRes.rows || []).forEach(r => { statusCounts[r.status] = Number(r.total || 0); });
        res.render('teknisi-orders', { page:'teknisi-orders', adminUser:user, adminNama:req.session.adminNama, adminRole:req.session.adminRole,
            orders:orders.rows, status, mode, statusCounts, orderStatusLabel, formatTgl, formatRupiah, csrfToken:req.csrfToken(), error:req.query.error||null });
    } catch(e) { console.error(e); res.status(500).send('Gagal memuat order teknisi.'); }
});

app.get('/teknisi/tickets', requireTechnisiRole, csrfProtection, async (req, res) => {
    try {
        const user = req.session.adminUser;
        const tickets = await pool.query(`
            SELECT t.id,t.kode_tiket,t.status,t.prioritas,t.keluhan,t.tanggal,t.sla_deadline,
                   pl.id_vryx,pl.nama,pl.no_hp,pl.alamat,pl.maps_url,pl.latitude,pl.longitude
            FROM pengaduan t LEFT JOIN pelanggan pl ON pl.id_vryx=t.id_vryx
            WHERE t.assigned_to=$1
            ORDER BY CASE WHEN t.status IN ('Selesai','Dibatalkan') THEN 2 ELSE 1 END,
                     CASE t.prioritas WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 ELSE 4 END,
                     t.tanggal DESC LIMIT 80
        `, [user]);
        res.render('teknisi-tickets', { page:'teknisi-tickets', adminUser:user, adminNama:req.session.adminNama, adminRole:req.session.adminRole,
            tickets:tickets.rows, formatTgl, csrfToken:req.csrfToken() });
    } catch(e) { console.error(e); res.status(500).send('Gagal memuat tiket teknisi.'); }
});


// ============================================================
// FIELD APP v9.1 — detail flow sales & teknisi
// ============================================================

app.post('/sales/prospect/new', requireSalesRole, csrfProtection, upload.fields([{name:'foto_ktp',maxCount:2},{name:'foto_rumah',maxCount:4},{name:'foto_patokan',maxCount:4}]), async (req, res) => {
    const { nama, no_hp, email, alamat, patokan, maps_url, latitude, longitude, area, catatan_sales } = req.body;
    if (!nama || !no_hp || !alamat) return res.redirect('/sales/prospect/new?error=Nama+HP+alamat+wajib+diisi');
    try {
        const kode = await generateProspectCode();
        let ktp={}, rumah={}, patokanFile={};
        if (req.files?.foto_ktp?.[0]) ktp = await uploadToStorage(req.files.foto_ktp[0], kode, 'prospect/ktp');
        if (req.files?.foto_rumah?.[0]) rumah = await uploadToStorage(req.files.foto_rumah[0], kode, 'prospect/rumah');
        if (req.files?.foto_patokan?.[0]) patokanFile = await uploadToStorage(req.files.foto_patokan[0], kode, 'prospect/patokan');
        const coords = resolveCoordinates({ latitude, longitude, maps_url });
        const ins = await pool.query(`INSERT INTO prospects (kode_prospect,nama,no_hp,email,alamat,patokan,maps_url,latitude,longitude,paket_layanan,harga_bulanan,area,catatan_sales,foto_ktp_path,foto_ktp_name,foto_rumah_path,foto_rumah_name,foto_patokan_path,foto_patokan_name,created_by)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20) RETURNING *`,
            [kode, sanitize(nama), sanitize(no_hp), sanitize(email), sanitize(alamat), sanitize(patokan), sanitize(maps_url), coords.latitude, coords.longitude, DEFAULT_PACKAGE_NAME, DEFAULT_PACKAGE_PRICE, sanitize(area || 'AMBOWETAN'), sanitize(catatan_sales), ktp.path||null, ktp.name||null, rumah.path||null, rumah.name||null, patokanFile.path||null, patokanFile.name||null, req.session.adminUser]);
        await logActivity(req, 'create_prospect', 'prospect', ins.rows[0].id, `Calon pelanggan ${sanitize(nama)} dibuat dari Sales App`, { kode_prospect:kode });
        await notifyNewProspect(ins.rows[0]);
        res.redirect(`/sales/prospects/${ins.rows[0].id}?pesan=Calon+pelanggan+berhasil+ditambahkan`);
    } catch(e) { console.error(e); res.redirect('/sales/prospect/new?error=Gagal+tambah+calon+pelanggan'); }
});

app.get('/sales/prospects/:id', requireSalesRole, csrfProtection, async (req, res) => {
    try {
        const [prRes, orderRes] = await Promise.all([
            pool.query('SELECT * FROM prospects WHERE id=$1 AND created_by=$2', [req.params.id, req.session.adminUser]),
            pool.query(`SELECT io.*, u.nama AS teknisi_nama, u.no_hp AS teknisi_hp
                        FROM installation_orders io LEFT JOIN users u ON u.username=io.assigned_to
                        WHERE io.prospect_id=$1 ORDER BY io.created_at DESC`, [req.params.id])
        ]);
        if (!prRes.rows.length) return res.redirect('/sales/prospects?error=Akses+prospect+ditolak');
        const raw = prRes.rows[0];
        const prospect = {
            ...raw,
            foto_ktp_signed_url: await getSignedUrl(raw.foto_ktp_path),
            foto_rumah_signed_url: await getSignedUrl(raw.foto_rumah_path),
            foto_patokan_signed_url: await getSignedUrl(raw.foto_patokan_path)
        };
        res.render('sales-prospect-detail', {
            page:'sales-prospect-detail', adminUser:req.session.adminUser, adminNama:req.session.adminNama, adminRole:req.session.adminRole,
            prospect, orders:orderRes.rows, prospectStatusLabel, orderStatusLabel, formatTgl, formatRupiah,
            csrfToken:req.csrfToken(), pesan:req.query.pesan||null, error:req.query.error||null
        });
    } catch(e) { console.error(e); res.redirect('/sales/prospects?error=Gagal+memuat+detail'); }
});

app.post('/sales/prospects/:id/status', requireSalesRole, csrfProtection, async (req, res) => {
    const status = sanitize(req.body.status || '');
    const allowed = ['BARU','VALIDASI','SIAP_PASANG','PENDING','GAGAL_PASANG','BATAL'];
    if (!allowed.includes(status)) return res.redirect(`/sales/prospects/${req.params.id}?error=Status+tidak+valid`);
    try {
        const own = await pool.query('SELECT id,created_by FROM prospects WHERE id=$1', [req.params.id]);
        if (!own.rows.length || own.rows[0].created_by !== req.session.adminUser) return res.redirect('/sales/prospects?error=Akses+ditolak');
        await pool.query('UPDATE prospects SET status=$1, updated_at=NOW() WHERE id=$2', [status, req.params.id]);
        await logActivity(req, 'sales_update_prospect_status', 'prospect', req.params.id, `Sales update status calon pelanggan menjadi ${status}`);
        res.redirect(`/sales/prospects/${req.params.id}?pesan=Status+prospect+diperbarui`);
    } catch(e) { console.error(e); res.redirect(`/sales/prospects/${req.params.id}?error=Gagal+update+status`); }
});

app.get('/teknisi/orders/:id', requireTechnisiRole, csrfProtection, async (req, res) => {
    try {
        const [oRes, logRes, itemsRes, materialRes] = await Promise.all([
            pool.query(`SELECT io.*, p.*, p.id AS prospect_id, io.id AS order_id, io.status AS order_status, io.created_at AS order_created_at
                        FROM installation_orders io JOIN prospects p ON p.id=io.prospect_id
                        WHERE io.id=$1 AND io.assigned_to=$2`, [req.params.id, req.session.adminUser]),
            pool.query('SELECT * FROM installation_logs WHERE order_id=$1 ORDER BY created_at DESC LIMIT 20', [req.params.id]),
            pool.query('SELECT id,nama,tipe,area,latitude,longitude,total_ports,ports_available,ports_used,status_port FROM network_points WHERE aktif IS DISTINCT FROM FALSE ORDER BY nama LIMIT 500'),
            pool.query(`SELECT m.id AS movement_id,m.jumlah,m.referensi,m.catatan,m.no_surat_jalan,m.created_at,m.installation_order_id,
                              i.id AS item_id,i.kode_barang,i.nama_barang,i.kategori,i.satuan
                       FROM inventory_movements m
                       JOIN inventory_items i ON i.id=m.item_id
                       WHERE m.teknisi_username=$2
                         AND m.tipe='keluar'
                         AND (m.installation_order_id IS NULL OR m.installation_order_id=$1)
                       ORDER BY CASE WHEN m.installation_order_id=$1 THEN 0 ELSE 1 END, m.created_at DESC
                       LIMIT 120`, [req.params.id, req.session.adminUser])
        ]);
        if (!oRes.rows.length) return res.redirect('/teknisi/orders?error=Order+tidak+ditemukan');
        const order = oRes.rows[0];
        const fatOdpMaxDistance = Number(process.env.FAT_ODP_MAX_DISTANCE_M || 200);
        const nearestAll = await getNearestNetworkPoints(order.latitude, order.longitude, 30);
        const nearbyNetworkPoints = nearestAll.filter(p => Number.isFinite(Number(p.distance_m)) && Number(p.distance_m) <= fatOdpMaxDistance);
        const nearest = nearbyNetworkPoints.slice(0, 8);
        const signed = {
            foto_ktp: await getSignedUrl(order.foto_ktp_path),
            foto_rumah: await getSignedUrl(order.foto_rumah_path),
            foto_patokan: await getSignedUrl(order.foto_patokan_path),
            foto_ont: await getSignedUrl(order.foto_ont_path),
            foto_redaman: await getSignedUrl(order.foto_redaman_path),
            foto_speedtest: await getSignedUrl(order.foto_speedtest_path),
            foto_instalasi: await getSignedUrl(order.foto_instalasi_path),
        };
        const materialRows = materialRes.rows || [];
        const materialText = m => `${m.kode_barang || ''} ${m.nama_barang || ''} ${m.kategori || ''}`.toLowerCase();
        const ontMaterials = materialRows.filter(m => /\bont\b|modem|router|zte|huawei|fiberhome/.test(materialText(m)));
        const dropcoreMaterials = materialRows.filter(m => /drop|core|kabel|cable|fiber|fo/.test(materialText(m)) && !/connector|konektor/.test(materialText(m)));
        const connectorMaterials = materialRows.filter(m => /connector|konektor|fast connector|patch/.test(materialText(m)));
        res.render('teknisi-order-detail', {
            page:'teknisi-order-detail', adminUser:req.session.adminUser, adminNama:req.session.adminNama, adminRole:req.session.adminRole,
            order, logs:logRes.rows, networkPoints:nearbyNetworkPoints, nearest, fatOdpMaxDistance, signed, checklist:parseChecklist(order.checklist),
            materialRows, ontMaterials, dropcoreMaterials, connectorMaterials,
            orderStatusLabel, prospectStatusLabel, formatTgl, formatMeters, formatRupiah,
            csrfToken:req.csrfToken(), pesan:req.query.pesan||null, error:req.query.error||null
        });
    } catch(e) { console.error(e); res.redirect('/teknisi/orders?error=Gagal+memuat+detail+order'); }
});

app.post('/teknisi/orders/:id/status', requireTechnisiRole, csrfProtection, async (req, res) => {
    const status = sanitize(req.body.status || '');
    const allowed = ['DITERIMA','JALAN','ON_SITE','PROSES','MENUNGGU_AKTIVASI','SELESAI','ESKALASI','BATAL'];
    if (!allowed.includes(status)) return res.redirect(`/teknisi/orders/${req.params.id}?error=Status+tidak+valid`);
    try {
        const ownRes = await pool.query('SELECT id,assigned_to,prospect_id FROM installation_orders WHERE id=$1', [req.params.id]);
        if (!ownRes.rows.length || ownRes.rows[0].assigned_to !== req.session.adminUser) return res.redirect('/teknisi/orders?error=Akses+order+ditolak');
        const order = await updateInstallationStatus(req.params.id, status, req.session.adminUser, sanitize(req.body.catatan));
        if (order) {
            await pool.query(`UPDATE prospects SET status=$1, updated_at=NOW() WHERE id=$2 AND status IS DISTINCT FROM 'AKTIF'`, [prospectStatusFromOrderStatus(status), order.prospect_id]);
            await logActivity(req, 'technician_update_installation_status', 'installation_order', req.params.id, `Teknisi update status pemasangan menjadi ${status}`);
        }
        res.redirect(`/teknisi/orders/${req.params.id}?pesan=Status+pemasangan+diperbarui`);
    } catch(e) { console.error(e); res.redirect(`/teknisi/orders/${req.params.id}?error=Gagal+update+status`); }
});

app.post('/teknisi/orders/:id/teknis', requireTechnisiRole, csrfProtection, upload.fields([{name:'foto_ont',maxCount:3},{name:'foto_redaman',maxCount:3},{name:'foto_speedtest',maxCount:3},{name:'foto_instalasi',maxCount:6}]), async (req, res) => {
    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        const current = await client.query(`SELECT io.*, p.kode_prospect FROM installation_orders io JOIN prospects p ON p.id=io.prospect_id WHERE io.id=$1 FOR UPDATE`, [req.params.id]);
        if (!current.rows.length || current.rows[0].assigned_to !== req.session.adminUser) { await client.query('ROLLBACK'); return res.redirect('/teknisi/orders?error=Akses+order+ditolak'); }
        const cur = current.rows[0];
        let fotoOnt={path:cur.foto_ont_path,name:cur.foto_ont_name}, fotoRed={path:cur.foto_redaman_path,name:cur.foto_redaman_name}, fotoSp={path:cur.foto_speedtest_path,name:cur.foto_speedtest_name}, fotoIns={path:cur.foto_instalasi_path,name:cur.foto_instalasi_name};
        if (req.files?.foto_ont?.[0]) fotoOnt = await uploadToStorage(req.files.foto_ont[0], req.params.id, 'installation/ont');
        if (req.files?.foto_redaman?.[0]) fotoRed = await uploadToStorage(req.files.foto_redaman[0], req.params.id, 'installation/redaman');
        if (req.files?.foto_speedtest?.[0]) fotoSp = await uploadToStorage(req.files.foto_speedtest[0], req.params.id, 'installation/speedtest');
        if (req.files?.foto_instalasi?.[0]) fotoIns = await uploadToStorage(req.files.foto_instalasi[0], req.params.id, 'installation/instalasi');
        // Checklist teknisi disederhanakan: tidak diwajibkan di UI, data lama tetap dipertahankan.
        const checklist = cur.checklist || {};
        const networkPointId = req.body.network_point_id || null;
        const portClean = normalizePortLabel(req.body.port);
        const parseChoice = (value) => {
            const raw = String(value || '');
            if (!raw) return { id:null, label:'' };
            const [idPart, ...labelParts] = raw.split(':::');
            const id = Number.parseInt(idPart, 10);
            return { id:Number.isFinite(id) ? id : null, label:sanitize(labelParts.join(':::')) };
        };
        const ontChoice = parseChoice(req.body.ont_choice);
        const dropcoreChoice = parseChoice(req.body.dropcore_choice);
        const connectorChoice = parseChoice(req.body.connector_choice);
        const snOnt = sanitize(req.body.sn_ont || ontChoice.label || cur.sn_ont || '');
        const dropcoreUsed = parseStockQty(req.body.panjang_kabel_meter);

        async function linkAssignedMaterial(movementId, note) {
            if (!movementId) return null;
            const mRes = await client.query(`SELECT m.*, i.nama_barang, i.satuan
                FROM inventory_movements m JOIN inventory_items i ON i.id=m.item_id
                WHERE m.id=$1 AND m.teknisi_username=$2 AND m.tipe='keluar'
                FOR UPDATE`, [movementId, req.session.adminUser]);
            if (!mRes.rows.length) return null;
            const m = mRes.rows[0];
            if (m.installation_order_id && String(m.installation_order_id) !== String(req.params.id)) throw new Error('Material sudah dipakai untuk WO lain');
            await client.query(`UPDATE inventory_movements
                SET installation_order_id=$1,
                    prospect_id=$2,
                    catatan=trim(COALESCE(catatan,'') || CASE WHEN COALESCE(catatan,'')='' THEN '' ELSE E'\n' END || $3)
                WHERE id=$4`, [req.params.id, cur.prospect_id, note, movementId]);
            await client.query(`UPDATE warehouse_ont_units SET status='TERPAKAI_PELANGGAN', installation_order_id=$1, updated_at=NOW() WHERE movement_out_id=$2`, [req.params.id, movementId]).catch(()=>{});
            return `${m.nama_barang} ${m.jumlah} ${m.satuan || ''}`;
        }

        async function consumeDropcoreMaterial(movementId, qtyUsed) {
            if (!movementId) return null;
            if (!qtyUsed || qtyUsed <= 0) throw new Error('Isi panjang dropcore yang dipakai');
            const mRes = await client.query(`SELECT m.*, i.nama_barang, i.satuan
                FROM inventory_movements m JOIN inventory_items i ON i.id=m.item_id
                WHERE m.id=$1 AND m.teknisi_username=$2 AND m.tipe='keluar'
                FOR UPDATE`, [movementId, req.session.adminUser]);
            if (!mRes.rows.length) return null;
            const m = mRes.rows[0];
            if (m.installation_order_id && String(m.installation_order_id) !== String(req.params.id)) throw new Error('Dropcore sudah dipakai untuk WO lain');
            const available = Number(m.jumlah || 0);
            if (qtyUsed > available + 0.0001) throw new Error(`Pemakaian dropcore melebihi sisa material teknisi (${available} ${m.satuan || ''})`);
            const note = `Dipakai teknisi untuk ${cur.kode_order || ('WO #' + req.params.id)}. Pemakaian dropcore: ${qtyUsed} ${m.satuan || 'meter'}.`;
            if (!m.installation_order_id && qtyUsed < available - 0.0001) {
                const remaining = Number((available - qtyUsed).toFixed(3));
                await client.query(`UPDATE inventory_movements
                    SET jumlah=$1,
                        catatan=trim(COALESCE(catatan,'') || CASE WHEN COALESCE(catatan,'')='' THEN '' ELSE E'\n' END || $2)
                    WHERE id=$3`, [remaining, `Sisa setelah dipakai untuk ${cur.kode_order || ('WO #' + req.params.id)}: ${remaining} ${m.satuan || ''}.`, movementId]);
                await client.query(`INSERT INTO inventory_movements (item_id,tipe,jumlah,stok_sebelum,stok_sesudah,tujuan,teknisi_username,tiket_id,id_vryx,prospect_id,installation_order_id,no_surat_jalan,referensi,catatan,created_by)
                    VALUES ($1,'keluar',$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14)`, [m.item_id, qtyUsed, m.stok_sebelum, m.stok_sesudah, `Pemakaian material ${cur.kode_order || ''}`, req.session.adminUser, m.tiket_id || null, m.id_vryx || null, cur.prospect_id, req.params.id, m.no_surat_jalan || null, m.referensi || null, note, req.session.adminUser]);
            } else {
                await client.query(`UPDATE inventory_movements
                    SET installation_order_id=$1,
                        prospect_id=$2,
                        catatan=trim(COALESCE(catatan,'') || CASE WHEN COALESCE(catatan,'')='' THEN '' ELSE E'\n' END || $3)
                    WHERE id=$4`, [req.params.id, cur.prospect_id, note, movementId]);
            }
            return `${m.nama_barang} ${qtyUsed} ${m.satuan || ''}`;
        }

        await reserveNetworkPointPort(client, { orderId:req.params.id, networkPointId, portLabel:portClean, actor:req.session.adminUser, idInternal:cur.kode_prospect });
        await client.query(`UPDATE installation_orders SET network_point_id=$1,fat_odp_name=$2,port=$3,jarak_meter=$4,panjang_kabel_meter=$5,sn_ont=$6,merk_ont=$7,mac_address=$8,redaman=$9,speedtest_result=$10,catatan_teknisi=$11,foto_ont_path=$12,foto_ont_name=$13,foto_redaman_path=$14,foto_redaman_name=$15,foto_speedtest_path=$16,foto_speedtest_name=$17,foto_instalasi_path=$18,foto_instalasi_name=$19,checklist=$20::jsonb,updated_at=NOW()
            WHERE id=$21`, [networkPointId, sanitize(req.body.fat_odp_name), portClean, parseOptionalNumber(req.body.jarak_meter), parseOptionalNumber(req.body.panjang_kabel_meter), snOnt, sanitize(req.body.merk_ont || cur.merk_ont || ''), sanitize(req.body.mac_address || cur.mac_address || ''), sanitize(req.body.redaman), sanitize(req.body.speedtest_result || cur.speedtest_result || ''), sanitize(req.body.catatan_teknisi), fotoOnt.path||null, fotoOnt.name||null, fotoRed.path||null, fotoRed.name||null, fotoSp.path||null, fotoSp.name||null, fotoIns.path||null, fotoIns.name||null, JSON.stringify(checklist), req.params.id]);
        if (['OPEN','DITERIMA','JALAN','ON_SITE'].includes(String(cur.status || '').toUpperCase())) {
            await client.query(`UPDATE installation_orders SET status='PROSES', updated_at=NOW() WHERE id=$1`, [req.params.id]);
            await client.query(`UPDATE prospects SET status='PROSES_PASANG', updated_at=NOW() WHERE id=$1 AND status IS DISTINCT FROM 'AKTIF'`, [cur.prospect_id]);
            await client.query(`INSERT INTO installation_logs (order_id,action,status_baru,changed_by,catatan) VALUES ($1,'status_update','PROSES',$2,$3)`, [req.params.id, req.session.adminUser, 'Teknisi membuka dan menyimpan menu pengerjaan.']);
        }

        const materialNotes = [];
        const ontNote = await linkAssignedMaterial(ontChoice.id, `ONT/SN dipakai untuk ${cur.kode_order || ('WO #' + req.params.id)}.`);
        if (ontNote) materialNotes.push(ontNote);
        const dropNote = await consumeDropcoreMaterial(dropcoreChoice.id, dropcoreUsed);
        if (dropNote) materialNotes.push(dropNote);
        const connectorNote = await linkAssignedMaterial(connectorChoice.id, `Connector/aksesoris dipakai untuk ${cur.kode_order || ('WO #' + req.params.id)}.`);
        if (connectorNote) materialNotes.push(connectorNote);

        const evidenceCount = [fotoOnt.path, fotoRed.path, fotoSp.path, fotoIns.path].filter(Boolean).length;
        const materialNote = materialNotes.length ? ` Material dipakai: ${materialNotes.join(', ')}.` : '';
        await client.query(`INSERT INTO installation_logs (order_id,action,changed_by,catatan) VALUES ($1,'technical_update',$2,$3)`, [req.params.id, req.session.adminUser, `${portClean ? `Data pengerjaan diperbarui. Port ${portClean} dikunci/reserved.` : 'Data pengerjaan diperbarui.'} Evidence opsional: ${evidenceCount} file.${materialNote}`]);
        await client.query('COMMIT');
        await logActivity(req, 'technician_update_installation_technical', 'installation_order', req.params.id, 'Teknisi update data teknis pemasangan');
        res.redirect(`/teknisi/orders/${req.params.id}?pesan=Data+teknis+berhasil+disimpan`);
    } catch(e) { await client.query('ROLLBACK').catch(()=>{}); console.error(e); res.redirect(`/teknisi/orders/${req.params.id}?error=${encodeURIComponent(e.message || 'Gagal simpan data teknis')}`); }
    finally { client.release(); }
});

app.get('/teknisi/tickets/:id', requireTechnisiRole, csrfProtection, async (req, res) => {
    try {
        const [tkRes, logRes, komRes, lampRes] = await Promise.all([
            pool.query(`SELECT t.*, pl.nama,pl.no_hp,pl.alamat,pl.maps_url,pl.latitude,pl.longitude,pl.paket_layanan
                        FROM pengaduan t LEFT JOIN pelanggan pl ON pl.id_vryx=t.id_vryx
                        WHERE t.id=$1 AND t.assigned_to=$2`, [req.params.id, req.session.adminUser]),
            pool.query('SELECT * FROM tiket_log WHERE tiket_id=$1 ORDER BY created_at DESC LIMIT 20', [req.params.id]),
            pool.query('SELECT * FROM tiket_komentar WHERE tiket_id=$1 ORDER BY created_at DESC LIMIT 20', [req.params.id]),
            pool.query('SELECT * FROM lampiran_tiket WHERE tiket_id=$1 ORDER BY created_at DESC LIMIT 10', [req.params.id])
        ]);
        if (!tkRes.rows.length) return res.redirect('/teknisi/tickets?error=Tiket+tidak+ditemukan');
        const tiket = { ...tkRes.rows[0], sla_status:slaWarning(tkRes.rows[0].sla_deadline, tkRes.rows[0].status) };
        const lampiran = [];
        for (const l of lampRes.rows) lampiran.push({ ...l, signed_url: await getSignedUrl(l.storage_path) });
        res.render('teknisi-ticket-detail', {
            page:'teknisi-ticket-detail', adminUser:req.session.adminUser, adminNama:req.session.adminNama, adminRole:req.session.adminRole,
            tiket, logs:logRes.rows, komentar:komRes.rows, lampiran, formatTgl,
            csrfToken:req.csrfToken(), pesan:req.query.pesan||null, error:req.query.error||null
        });
    } catch(e) { console.error(e); res.redirect('/teknisi/tickets?error=Gagal+memuat+detail+tiket'); }
});

app.post('/teknisi/tickets/:id/status', requireTechnisiRole, csrfProtection, async (req, res) => {
    const status = sanitize(req.body.status || '');
    const allowed = ['Proses','Dalam Perjalanan','On Site','Eskalasi','Selesai'];
    if (!allowed.includes(status)) return res.redirect(`/teknisi/tickets/${req.params.id}?error=Status+tidak+valid`);
    try {
        const old = await pool.query('SELECT * FROM pengaduan WHERE id=$1 AND assigned_to=$2', [req.params.id, req.session.adminUser]);
        if (!old.rows.length) return res.redirect('/teknisi/tickets?error=Akses+tiket+ditolak');
        const statusLama = old.rows[0].status;
        const resolvedAt = (status === 'Selesai' && statusLama !== 'Selesai') ? 'NOW()' : 'resolved_at';
        await pool.query(`UPDATE pengaduan SET status=$1,resolved_at=${resolvedAt} WHERE id=$2`, [status, req.params.id]);
        await pool.query('INSERT INTO tiket_log (tiket_id,status_lama,status_baru,changed_by,catatan) VALUES ($1,$2,$3,$4,$5)', [req.params.id, statusLama, status, req.session.adminUser, sanitize(req.body.catatan)||null]);
        if (statusLama !== status) {
            const plRes = await pool.query('SELECT * FROM pelanggan WHERE id_vryx=$1', [old.rows[0].id_vryx]);
            if (plRes.rows.length > 0) await notifyStatusUpdate(plRes.rows[0], { ...old.rows[0], id:req.params.id, status }, req.body.catatan || '');
        }
        await logActivity(req, 'technician_update_ticket_status', 'tiket', req.params.id, `Teknisi update tiket: ${statusLama} → ${status}`);
        res.redirect(`/teknisi/tickets/${req.params.id}?pesan=Status+tiket+diperbarui`);
    } catch(e) { console.error(e); res.redirect(`/teknisi/tickets/${req.params.id}?error=Gagal+update+status`); }
});

app.get('/teknisi/maps', requireTechnisiRole, csrfProtection, async (req, res) => {
    try {
        const points = await pool.query('SELECT id,nama,tipe,area,latitude,longitude,total_ports,ports_available,ports_used,status_port FROM network_points WHERE aktif IS DISTINCT FROM FALSE ORDER BY area,nama LIMIT 300');
        res.render('teknisi-maps', { page:'teknisi-maps', adminUser:req.session.adminUser, adminNama:req.session.adminNama, adminRole:req.session.adminRole, points:points.rows, csrfToken:req.csrfToken() });
    } catch(e) { console.error(e); res.redirect('/teknisi/home?error=Gagal+memuat+maps'); }
});

app.get('/teknisi/material', requireTechnisiRole, csrfProtection, async (req, res) => {
    try {
        const rows = await pool.query(`SELECT m.*, i.kode_barang, i.nama_barang, i.satuan, io.kode_order, p.kode_prospect, p.nama AS prospect_nama
            FROM inventory_movements m
            JOIN inventory_items i ON i.id=m.item_id
            LEFT JOIN installation_orders io ON io.id=m.installation_order_id
            LEFT JOIN prospects p ON p.id=m.prospect_id
            WHERE m.teknisi_username=$1
            ORDER BY m.created_at DESC LIMIT 80`, [req.session.adminUser]);
        res.render('teknisi-material', { page:'teknisi-material', adminUser:req.session.adminUser, adminNama:req.session.adminNama, adminRole:req.session.adminRole, movements:rows.rows, formatTgl, csrfToken:req.csrfToken() });
    } catch(e) { console.error(e); res.redirect('/teknisi/home?error=Gagal+memuat+material'); }
});

// ============================================================
// ADMIN DASHBOARD
// ============================================================
app.get('/admin', requireAdmin, async (req, res) => {
    if (req.session.adminRole === 'teknisi') return res.redirect('/teknisi/home');
    if (req.session.adminRole === 'sales') return res.redirect('/sales/home');
    if (req.session.adminRole === 'warehouse') return res.redirect('/admin/warehouse');
    try {
        const page     = Math.max(1, parseInt(req.query.page)||1);
        const limit    = 20;
        const offset   = (page-1)*limit;
        const search   = req.query.q || '';
        const status   = req.query.status || '';
        const prioritas = req.query.prioritas || '';
        const dateFrom = req.query.from || '';
        const dateTo   = req.query.to || '';
        const assigned = req.query.assigned || '';

        let where = ['1=1'];
        let params = [];
        let pi = 1;

        if (search) { where.push(`(p.id_vryx ILIKE $${pi} OR pl.nama ILIKE $${pi} OR p.keluhan ILIKE $${pi})`); params.push(`%${search}%`); pi++; }
        if (status)  { where.push(`p.status=$${pi}`); params.push(status); pi++; }
        if (prioritas) { where.push(`p.prioritas=$${pi}`); params.push(prioritas); pi++; }
        if (dateFrom) { where.push(`p.tanggal >= $${pi}`); params.push(dateFrom); pi++; }
        if (dateTo)   { where.push(`p.tanggal <= $${pi}::date + interval '1 day'`); params.push(dateTo); pi++; }
        if (assigned) { where.push(`p.assigned_to=$${pi}`); params.push(assigned); pi++; }

        const whereStr = where.join(' AND ');

        const [tiketRes, countRes, statsRes, totalPlRes, noOfficialRes, chartRes, usersRes, activityRes, prospectSummaryRes, orderSummaryRes, lowStockRes] = await Promise.all([
            pool.query(`
                SELECT p.id, p.id_vryx, pl.nama, pl.no_hp, p.keluhan, p.status,
                       p.prioritas, p.sla_deadline, p.assigned_to, p.tanggal,
                       p.attachment_url, p.attachment_path
                FROM pengaduan p JOIN pelanggan pl ON p.id_vryx=pl.id_vryx
                WHERE ${whereStr}
                ORDER BY CASE p.prioritas WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 ELSE 4 END, p.tanggal DESC
                LIMIT ${limit} OFFSET ${offset}
            `, params),
            pool.query(`SELECT COUNT(*) FROM pengaduan p JOIN pelanggan pl ON p.id_vryx=pl.id_vryx WHERE ${whereStr}`, params),
            pool.query(`
                SELECT COUNT(*) AS total,
                    COUNT(*) FILTER (WHERE status='Pending')  AS pending,
                    COUNT(*) FILTER (WHERE status='Proses')   AS proses,
                    COUNT(*) FILTER (WHERE status='Selesai')  AS selesai,
                    COUNT(*) FILTER (WHERE tanggal>=NOW()-INTERVAL '7 days') AS minggu_ini,
                    COUNT(*) FILTER (WHERE sla_deadline<NOW() AND status!='Selesai') AS sla_overdue,
                    ROUND(AVG(EXTRACT(EPOCH FROM (resolved_at - tanggal))/3600) FILTER (WHERE status='Selesai' AND resolved_at IS NOT NULL)::numeric,1) AS avg_jam
                FROM pengaduan
            `),
            pool.query("SELECT COUNT(*) AS total FROM pelanggan WHERE status_pelanggan='aktif'"),
            pool.query(`SELECT COUNT(*) AS total FROM pelanggan WHERE status_pelanggan='aktif' AND (id_pelanggan_starlite IS NULL OR id_pelanggan_starlite='')`),
            pool.query(`
                SELECT TO_CHAR(DATE_TRUNC('week',tanggal),'DD Mon') AS minggu,
                    COUNT(*) AS total,
                    COUNT(*) FILTER (WHERE status='Selesai') AS selesai
                FROM pengaduan WHERE tanggal>=NOW()-INTERVAL '4 weeks'
                GROUP BY DATE_TRUNC('week',tanggal) ORDER BY DATE_TRUNC('week',tanggal)
            `),
            pool.query(`SELECT id, username, nama, role, no_hp, telegram_chat_id FROM users WHERE role='teknisi' AND aktif IS DISTINCT FROM FALSE ORDER BY nama`),
            pool.query(`SELECT * FROM activity_log ORDER BY created_at DESC LIMIT 8`),
            pool.query(`
                SELECT COUNT(*) AS total,
                    COUNT(*) FILTER (WHERE status='BARU') AS baru,
                    COUNT(*) FILTER (WHERE status IN ('VALIDASI','SIAP_PASANG','DIJADWALKAN','DIKIRIM_TEKNISI','PROSES_PASANG','MENUNGGU_AKTIVASI','PENDING')) AS proses,
                    COUNT(*) FILTER (WHERE status='AKTIF') AS aktif,
                    COUNT(*) FILTER (WHERE created_at::date = CURRENT_DATE) AS hari_ini
                FROM prospects
            `),
            pool.query(`
                SELECT COUNT(*) AS total,
                    COUNT(*) FILTER (WHERE status NOT IN ('SELESAI','BATAL')) AS aktif,
                    COUNT(*) FILTER (WHERE status='SELESAI' AND selesai_at::date = CURRENT_DATE) AS selesai_hari_ini,
                    COUNT(*) FILTER (WHERE assigned_to IS NULL AND status NOT IN ('SELESAI','BATAL')) AS belum_assign
                FROM installation_orders
            `),
            pool.query(`SELECT COUNT(*) AS total FROM inventory_items WHERE aktif IS DISTINCT FROM FALSE AND stok <= minimum_stok`)
        ]);

        const totalRows = parseInt(countRes.rows[0].count);
        const totalPages = Math.ceil(totalRows / limit);

        // FIX #8 — Build map username → nama lengkap
        const usersMap = {};
        usersRes.rows.forEach(u => { usersMap[u.username] = u.nama || u.username; });

        const dataPengaduan = tiketRes.rows.map(t => ({
            ...t,
            tanggal: formatTgl(t.tanggal),
            sla_status: slaWarning(t.sla_deadline, t.status),
            sla_overdue: isSLABreached(t.sla_deadline) && t.status!=='Selesai',
            assigned_nama: t.assigned_to ? (usersMap[t.assigned_to] || t.assigned_to) : null, // FIX #8
        }));

        res.render('admin', {
            dataPengaduan, stats: statsRes.rows[0],
            totalPelanggan: totalPlRes.rows[0].total,
            pelangganTanpaIdResmi: noOfficialRes.rows[0].total,
            chartData: JSON.stringify(chartRes.rows),
            adminUser: req.session.adminUser,
            adminNama: req.session.adminNama,
            adminRole: req.session.adminRole,
            adminUsers: usersRes.rows,
            activities: activityRes.rows.map(a => ({ ...a, created_at: formatTgl(a.created_at) })),
            adminSummary: {
                prospects: prospectSummaryRes.rows[0] || {},
                orders: orderSummaryRes.rows[0] || {},
                low_stock: lowStockRes.rows[0]?.total || 0
            },
            pagination: { page, totalPages, total: totalRows, limit },
            filters: { search, status, prioritas, dateFrom, dateTo, assigned }
        });
    } catch(e) { console.error(e); res.status(500).send('Gagal memuat dashboard.'); }
});

// v8.1 — Update status tiket dengan role guard.
// Manager boleh assign/SLA; teknisi hanya boleh update tiket miliknya.
app.post('/admin/update/:id', requireHelpdeskAccess, async (req, res) => {
    let { status, catatan, assigned_to, sla_deadline } = req.body;
    const tiketId = req.params.id;

    if (!STATUS_OPTIONS.includes(status)) {
        return res.redirect('/admin?error=Status+tidak+valid');
    }
    const isTech = req.session.adminRole === 'teknisi';
    if (isTech && !['Proses','Dalam Perjalanan','On Site','Eskalasi','Selesai'].includes(status)) {
        return res.redirect(`/admin/tiket/${tiketId}?error=Teknisi+hanya+bisa+update+status+lapangan`);
    }

    try {
        const old = await pool.query('SELECT status, keluhan, id_vryx, assigned_to, kategori, prioritas, kode_tiket, sla_deadline FROM pengaduan WHERE id=$1', [tiketId]);
        if (!old.rows.length) return res.redirect('/admin');
        if (!canAccessTicket(req, old.rows[0])) return res.redirect('/admin?error=Akses+tiket+ditolak');
        const { status: statusLama, keluhan, id_vryx } = old.rows[0];

        if (isTech) {
            assigned_to = old.rows[0].assigned_to;
            sla_deadline = null;
        } else if (assigned_to) {
            const userCheck = await pool.query("SELECT username,nama,role,no_hp,telegram_chat_id FROM users WHERE username=$1 AND role='teknisi' AND aktif IS DISTINCT FROM FALSE", [assigned_to]);
            if (!userCheck.rows.length) return res.redirect('/admin?error=Teknisi+tidak+valid');
        }

        const resolvedAt = (status === 'Selesai' && statusLama !== 'Selesai') ? 'NOW()' : 'resolved_at';
        await pool.query(
            `UPDATE pengaduan
             SET status=$1,
                 assigned_to=$2,
                 resolved_at=${resolvedAt},
                 sla_deadline = CASE WHEN $4::text IS NULL OR $4::text='' THEN sla_deadline ELSE $4::timestamp END
             WHERE id=$3`,
            [status, assigned_to||null, tiketId, sla_deadline || null]
        );
        await pool.query(
            'INSERT INTO tiket_log (tiket_id,status_lama,status_baru,changed_by,catatan) VALUES ($1,$2,$3,$4,$5)',
            [tiketId, statusLama, status, req.session.adminUser, sanitize(catatan)||null]
        );
        if (statusLama !== status) {
            const plRes = await pool.query('SELECT * FROM pelanggan WHERE id_vryx=$1', [id_vryx]);
            if (plRes.rows.length > 0) {
                await notifyStatusUpdate(plRes.rows[0], { ...old.rows[0], id: tiketId, status, sla_deadline: sla_deadline || old.rows[0].sla_deadline }, catatan || '');
            }
        }
        if (!isTech && assigned_to && assigned_to !== old.rows[0].assigned_to) {
            const techRes = await pool.query('SELECT username,nama,role,no_hp,telegram_chat_id FROM users WHERE username=$1', [assigned_to]);
            const plFull = await pool.query('SELECT * FROM pelanggan WHERE id_vryx=$1', [id_vryx]);
            if (techRes.rows.length && plFull.rows.length) await notifyTechnicianAssigned(techRes.rows[0], plFull.rows[0], { id:tiketId, keluhan, prioritas:old.rows[0].prioritas, status, kategori:old.rows[0].kategori });
        }
        await logActivity(req, 'update_ticket', 'tiket', tiketId, `Update tiket #${tiketId}: ${statusLama} → ${status}`, { status_lama: statusLama, status_baru: status, assigned_to: assigned_to || null, sla_deadline: sla_deadline || null });
        const fromTiket = req.body.from_tiket === '1' || isTech;
        res.redirect(fromTiket ? `/admin/tiket/${tiketId}` : '/admin' + (req.query.page ? `?page=${req.query.page}` : ''));
    } catch(e) { console.error(e); res.redirect(isTech ? `/admin/tiket/${tiketId}?error=Gagal+update+status` : '/admin'); }
});

// FIX #3 + #7 — Bulk action dengan CSRF dan validasi ids
app.post('/admin/bulk', requireHelpdeskManager, async (req, res) => {
    const { action, tiket_ids } = req.body;

    // FIX #7 — Validasi tidak kosong
    if (!tiket_ids) return res.redirect('/admin?error=Tidak+ada+tiket+yang+dipilih');
    const ids = Array.isArray(tiket_ids) ? tiket_ids : [tiket_ids];
    const validIds = ids.filter(id => id && /^\d+$/.test(String(id))).map(Number);
    if (!validIds.length) return res.redirect('/admin?error=Tidak+ada+tiket+yang+dipilih');

    try {
        if (action === 'hapus') {
            await logActivity(req, 'bulk_delete_ticket', 'tiket', validIds.join(','), `Bulk hapus ${validIds.length} tiket`, { ids: validIds });
            await pool.query('DELETE FROM pengaduan WHERE id=ANY($1::int[])', [validIds]);
        } else if (STATUS_OPTIONS.includes(action)) {
            for (const id of validIds) {
                const old = await pool.query('SELECT status,keluhan,id_vryx FROM pengaduan WHERE id=$1', [id]);
                if (!old.rows.length) continue;
                const { status: statusLama, keluhan, id_vryx } = old.rows[0];
                await pool.query(
                    `UPDATE pengaduan
                     SET status=$1,
                         resolved_at = CASE
                           WHEN $1='Selesai' THEN NOW()
                           ELSE resolved_at
                         END
                     WHERE id=$2`,
                    [action, id]
                );
                await pool.query('INSERT INTO tiket_log (tiket_id,status_lama,status_baru,changed_by,catatan) VALUES ($1,$2,$3,$4,$5)',
                    [id, statusLama, action, req.session.adminUser, 'Bulk update']);
                await logActivity(req, 'bulk_update_ticket', 'tiket', id, `Bulk update tiket #${id}: ${statusLama} → ${action}`, { status_lama: statusLama, status_baru: action });
                if (statusLama !== action) {
                    const pl = await pool.query('SELECT nama,no_hp FROM pelanggan WHERE id_vryx=$1', [id_vryx]);
                    if (pl.rows.length) await kirimWA(pl.rows[0].no_hp, pesanWA(pl.rows[0].nama, id_vryx, keluhan, action));
                }
            }
        }
        res.redirect('/admin');
    } catch(e) { console.error(e); res.redirect('/admin'); }
});

// FIX #3 — Hapus tiket dengan CSRF
app.post('/admin/hapus/:id', requireHelpdeskManager, async (req, res) => {
    try {
        await logActivity(req, 'delete_ticket', 'tiket', req.params.id, `Tiket #${req.params.id} dihapus`);
        await pool.query('DELETE FROM pengaduan WHERE id=$1', [req.params.id]);
        res.redirect('/admin');
    } catch(e) { res.redirect('/admin'); }
});

// ============================================================
// DETAIL TIKET
// ============================================================
app.get('/admin/tiket/:id', requireHelpdeskAccess, async (req, res) => {
    try {
        const [tiketRes, logRes, komRes, lampiranRes, tplRes, usersRes] = await Promise.all([
            pool.query(`SELECT p.*, pl.nama, pl.no_hp, pl.alamat FROM pengaduan p JOIN pelanggan pl ON p.id_vryx=pl.id_vryx WHERE p.id=$1`, [req.params.id]),
            pool.query(`SELECT * FROM tiket_log WHERE tiket_id=$1 ORDER BY created_at DESC`, [req.params.id]),
            pool.query(`SELECT * FROM tiket_komentar WHERE tiket_id=$1 ORDER BY created_at ASC`, [req.params.id]),
            pool.query(`SELECT * FROM lampiran_tiket WHERE tiket_id=$1 ORDER BY created_at ASC`, [req.params.id]),
            pool.query(`SELECT * FROM tiket_template ORDER BY id`),
            pool.query(`SELECT id,username,nama,role,no_hp,telegram_chat_id FROM users WHERE role='teknisi' AND aktif IS DISTINCT FROM FALSE ORDER BY nama`)
        ]);
        if (!tiketRes.rows.length) return res.redirect('/admin');

        const tiketRaw = tiketRes.rows[0];
        if (!canAccessTicket(req, tiketRaw)) return res.redirect('/admin?error=Akses+tiket+ditolak');

        // FIX #6 — Signed URL untuk attachment private
        let attachmentSignedUrl = null;
        if (tiketRaw.attachment_path) {
            attachmentSignedUrl = await getSignedUrl(tiketRaw.attachment_path);
        } else if (tiketRaw.attachment_url) {
            attachmentSignedUrl = tiketRaw.attachment_url; // legacy fallback
        }

        // FIX #8 — Resolve assigned_to ke nama
        const usersMap = {};
        usersRes.rows.forEach(u => { usersMap[u.username] = u.nama || u.username; });

        const tiket = {
            ...tiketRaw,
            tanggal: formatTgl(tiketRaw.tanggal),
            sla_deadline_fmt: formatTgl(tiketRaw.sla_deadline),
            sla_status: slaWarning(tiketRaw.sla_deadline, tiketRaw.status),
            sla_overdue: isSLABreached(tiketRaw.sla_deadline) && tiketRaw.status!=='Selesai',
            attachment_signed_url: attachmentSignedUrl,
            assigned_nama: tiketRaw.assigned_to ? (usersMap[tiketRaw.assigned_to] || tiketRaw.assigned_to) : null,
            sla_deadline_input: formatDateTimeLocal(tiketRaw.sla_deadline),
        };
        const log      = logRes.rows.map(l => ({ ...l, created_at: formatTgl(l.created_at) }));
        const komentar = komRes.rows.map(k => ({ ...k, created_at: formatTgl(k.created_at) }));
        const timelineRaw = [
            { type:'create', icon:'🎫', title:'Tiket dibuat', actor:tiketRaw.created_by || tiketRaw.channel || 'system', note:`Channel: ${tiketRaw.channel || '-'}`, date:tiketRaw.tanggal },
            ...logRes.rows.map(l => ({ type:'status', icon:l.status_baru==='Selesai'?'✅':l.status_baru==='Eskalasi'?'⚠️':'🔄', title:`${l.status_lama || 'Baru'} → ${l.status_baru || '-'}`, actor:l.changed_by || 'system', note:l.catatan || '', date:l.created_at })),
            ...komRes.rows.map(k => ({ type:'comment', icon:'💬', title:'Catatan internal', actor:k.admin_user || 'admin', note:k.isi, date:k.created_at })),
            ...lampiranRes.rows.map(a => ({ type:'upload', icon:'📎', title:'Lampiran diupload', actor:a.uploaded_by || 'admin', note:a.file_name || a.storage_path, date:a.created_at })),
        ].sort((a,b)=>new Date(a.date)-new Date(b.date));
        const timeline = timelineRaw.map(t => ({ ...t, date_fmt: formatTgl(t.date) }));

        res.render('tiket-detail', {
            tiket, log, komentar, timeline,
            templates: tplRes.rows,
            adminUsers: usersRes.rows,
            adminUser: req.session.adminUser,
            adminNama: req.session.adminNama,
            adminRole: req.session.adminRole,
            csrfToken: req.csrfToken(),
            pesan: req.query.pesan||null,
            error: req.query.error||null,
        });
    } catch(e) { console.error(e); res.redirect('/admin'); }
});

// FIX #3 + #6 — Upload attachment (admin only) dengan CSRF, simpan path
app.post('/admin/tiket/:id/upload', requireHelpdeskAccess, upload.single('attachment'), async (req, res) => {
    try {
        const tk = await pool.query('SELECT id,assigned_to FROM pengaduan WHERE id=$1', [req.params.id]);
        if (!tk.rows.length || !canAccessTicket(req, tk.rows[0])) return res.redirect('/admin?error=Akses+tiket+ditolak');
        if (!req.file) return res.redirect(`/admin/tiket/${req.params.id}`);
        const { path: storagePath, name, mime } = await uploadToStorage(req.file, req.params.id, 'tiket');
        await pool.query(
            'UPDATE pengaduan SET attachment_path=$1, attachment_name=$2 WHERE id=$3',
            [storagePath, name, req.params.id]
        );
        await pool.query('INSERT INTO lampiran_tiket (tiket_id,storage_path,file_name,mime_type,uploaded_by) VALUES ($1,$2,$3,$4,$5)', [req.params.id, storagePath, name, mime, req.session.adminUser]);
        await logActivity(req, 'upload_ticket_attachment', 'tiket', req.params.id, `Lampiran tiket #${req.params.id} diupload`, { file_name: name });
        res.redirect(`/admin/tiket/${req.params.id}`);
    } catch(e) { console.error(e); res.redirect(`/admin/tiket/${req.params.id}`); }
});

// FIX #3 — Komentar dengan CSRF
app.post('/admin/tiket/:id/komentar', requireHelpdeskAccess, async (req, res) => {
    const isi = sanitize(req.body.isi);
    if (!isi) return res.redirect(`/admin/tiket/${req.params.id}`);
    try {
        const tk = await pool.query('SELECT id,assigned_to FROM pengaduan WHERE id=$1', [req.params.id]);
        if (!tk.rows.length || !canAccessTicket(req, tk.rows[0])) return res.redirect('/admin?error=Akses+tiket+ditolak');
        await pool.query('INSERT INTO tiket_komentar (tiket_id,admin_user,isi) VALUES ($1,$2,$3)', [req.params.id, req.session.adminUser, isi]);
        await logActivity(req, 'add_ticket_comment', 'tiket', req.params.id, `Catatan ditambahkan ke tiket #${req.params.id}`);
        res.redirect(`/admin/tiket/${req.params.id}`);
    } catch(e) { res.redirect(`/admin/tiket/${req.params.id}`); }
});

// ============================================================
// TEMPLATE BALASAN
// ============================================================
app.get('/admin/templates', requireHelpdeskManager, async (req, res) => {
    try {
        const result = await pool.query('SELECT * FROM tiket_template ORDER BY id');
        res.render('templates', {
            templates: result.rows,
            adminUser: req.session.adminUser,
            adminNama: req.session.adminNama,
            adminRole: req.session.adminRole,
            pesan: req.query.pesan||null,
            csrfToken: req.csrfToken(),
        });
    } catch(e) { res.redirect('/admin'); }
});

app.post('/admin/templates/tambah', requireHelpdeskManager, async (req, res) => {
    const { judul, isi } = req.body;
    if (!judul || !isi) return res.redirect('/admin/templates');
    try {
        await pool.query('INSERT INTO tiket_template (judul,isi,created_by) VALUES ($1,$2,$3)', [sanitize(judul), sanitize(isi), req.session.adminUser]);
        res.redirect('/admin/templates?pesan=Template+berhasil+ditambahkan');
    } catch(e) { res.redirect('/admin/templates'); }
});

app.post('/admin/templates/hapus/:id', requireHelpdeskManager, async (req, res) => {
    try {
        await pool.query('DELETE FROM tiket_template WHERE id=$1', [req.params.id]);
        res.redirect('/admin/templates?pesan=Template+dihapus');
    } catch(e) { res.redirect('/admin/templates'); }
});

app.get('/api/template/:id', requireHelpdeskAccess, async (req, res) => {
    try {
        const result = await pool.query('SELECT judul, isi FROM tiket_template WHERE id=$1', [req.params.id]);
        if (!result.rows.length) return res.json({ judul:'', isi:'' });
        res.json({ judul: result.rows[0].judul, isi: result.rows[0].isi });
    } catch(e) { res.json({ isi:'' }); }
});

// ============================================================
// MANAJEMEN PELANGGAN
// ============================================================
app.get('/admin/pelanggan', requireProjectManager, async (req, res) => {
    try {
        const idResmi = sanitize(req.query.id_resmi || '');
        const filterStatus = sanitize(req.query.status || 'aktif');
        const params = [];
        let where = 'WHERE 1=1';
        if (idResmi === 'kosong') where += ` AND (p.id_pelanggan_starlite IS NULL OR p.id_pelanggan_starlite='') AND p.status_pelanggan='aktif'`;
        if (filterStatus && filterStatus !== 'semua' && idResmi !== 'kosong') {
            params.push(filterStatus);
            where += ` AND p.status_pelanggan=$${params.length}`;
        }
        const [result, statsRes] = await Promise.all([
            pool.query(`
                SELECT p.*, COUNT(pg.id) AS total_tiket,
                       COUNT(pg.id) FILTER (WHERE pg.status='Pending') AS pending_tiket
                FROM pelanggan p LEFT JOIN pengaduan pg ON p.id_vryx=pg.id_vryx
                ${where}
                GROUP BY p.id_vryx, p.id_pelanggan_starlite, p.nama, p.no_hp, p.email, p.alamat, p.patokan, p.maps_url, p.latitude, p.longitude, p.paket_layanan, p.harga_bulanan, p.status_pelanggan, p.foto_rumah_path, p.foto_rumah_name, p.foto_ktp_path, p.foto_ktp_name, p.created_by, p.tanggal_daftar
                ORDER BY p.tanggal_daftar DESC
            `, params),
            pool.query(`SELECT COALESCE(status_pelanggan,'aktif') AS status_pelanggan, COUNT(*)::int AS total FROM pelanggan GROUP BY COALESCE(status_pelanggan,'aktif')`)
        ]);
        res.render('pelanggan', {
            dataPelanggan: result.rows,
            statsPelanggan: statsRes.rows,
            filters: { id_resmi: idResmi, status: filterStatus },
            customerStatusLabel,
            formatRupiah,
            adminUser: req.session.adminUser,
            adminNama: req.session.adminNama,
            adminRole: req.session.adminRole,
            csrfToken: req.csrfToken(),
            pesan: req.query.pesan || null,
            error: req.query.error || null,
        });
    } catch(e) { console.error(e); res.status(500).send('Gagal memuat pelanggan. Pastikan schema v8 sudah dijalankan.'); }
});

app.post('/admin/pelanggan/tambah', requireProjectManager, upload.fields([{name:'foto_rumah',maxCount:1},{name:'foto_ktp',maxCount:1}]), async (req, res) => {
    const { nama, no_hp, email, alamat, patokan, maps_url, latitude, longitude, status_pelanggan } = req.body;
    const idOfficial = normalizeIdVryx(req.body.id_pelanggan_starlite || '');
    if (!nama || !no_hp || !alamat) return res.redirect('/admin/pelanggan?error=Nama+HP+alamat+wajib+diisi');
    try {
        const id_vryx = await generateCustomerInternalCode();
        if (idOfficial) {
            const existsOfficial = await pool.query('SELECT id_vryx FROM pelanggan WHERE id_pelanggan_starlite=$1 OR id_vryx=$1', [idOfficial]);
            if (existsOfficial.rows.length) return res.redirect('/admin/pelanggan?error=ID+resmi+Starlite+sudah+digunakan');
        }
        let rumah={}, ktp={};
        if (req.files?.foto_rumah?.[0]) rumah = await uploadToStorage(req.files.foto_rumah[0], id_vryx, 'pelanggan/rumah');
        if (req.files?.foto_ktp?.[0]) ktp = await uploadToStorage(req.files.foto_ktp[0], id_vryx, 'pelanggan/ktp');
        const coords = resolveCoordinates({ latitude, longitude, maps_url });
        const inserted = await pool.query(`INSERT INTO pelanggan
            (id_vryx,id_pelanggan_starlite,nama,no_hp,email,alamat,patokan,maps_url,latitude,longitude,paket_layanan,harga_bulanan,status_pelanggan,foto_rumah_path,foto_rumah_name,foto_ktp_path,foto_ktp_name,created_by)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18) RETURNING *`,
            [id_vryx, idOfficial || null, sanitize(nama), sanitize(no_hp), sanitize(email), sanitize(alamat), sanitize(patokan), sanitize(maps_url), coords.latitude, coords.longitude, DEFAULT_PACKAGE_NAME, DEFAULT_PACKAGE_PRICE, status_pelanggan||'aktif', rumah.path||null, rumah.name||null, ktp.path||null, ktp.name||null, req.session.adminUser]);
        await notifyNewCustomer(inserted.rows[0]);
        await logActivity(req, 'create_customer', 'pelanggan', id_vryx, `Pelanggan ${sanitize(nama)} dibuat`, { id_vryx, id_pelanggan_starlite:idOfficial || null });
        res.redirect('/admin/pelanggan?pesan=Pelanggan+berhasil+ditambahkan');
    } catch(e) { console.error(e); res.redirect('/admin/pelanggan?error=Gagal+tambah+pelanggan'); }
});

app.post('/admin/pelanggan/edit/:id_vryx', requireProjectManager, upload.fields([{name:'foto_rumah',maxCount:1},{name:'foto_ktp',maxCount:1}]), async (req, res) => {
    const { nama, no_hp, email, alamat, patokan, maps_url, latitude, longitude, status_pelanggan } = req.body;
    try {
        const current = await pool.query('SELECT * FROM pelanggan WHERE id_vryx=$1', [req.params.id_vryx]);
        if (!current.rows.length) return res.redirect('/admin/pelanggan');
        let rumah={path:current.rows[0].foto_rumah_path,name:current.rows[0].foto_rumah_name};
        let ktp={path:current.rows[0].foto_ktp_path,name:current.rows[0].foto_ktp_name};
        if (req.files?.foto_rumah?.[0]) rumah = await uploadToStorage(req.files.foto_rumah[0], req.params.id_vryx, 'pelanggan/rumah');
        if (req.files?.foto_ktp?.[0]) ktp = await uploadToStorage(req.files.foto_ktp[0], req.params.id_vryx, 'pelanggan/ktp');
        const coords = resolveCoordinates({ latitude, longitude, maps_url });
        await pool.query(`UPDATE pelanggan SET nama=$1,no_hp=$2,email=$3,alamat=$4,patokan=$5,maps_url=$6,latitude=$7,longitude=$8,paket_layanan=$9,harga_bulanan=$10,status_pelanggan=$11,foto_rumah_path=$12,foto_rumah_name=$13,foto_ktp_path=$14,foto_ktp_name=$15 WHERE id_vryx=$16`,
            [sanitize(nama), sanitize(no_hp), sanitize(email), sanitize(alamat), sanitize(patokan), sanitize(maps_url), coords.latitude, coords.longitude, DEFAULT_PACKAGE_NAME, DEFAULT_PACKAGE_PRICE, status_pelanggan||'aktif', rumah.path||null, rumah.name||null, ktp.path||null, ktp.name||null, req.params.id_vryx]);
        await logActivity(req, 'update_customer', 'pelanggan', req.params.id_vryx, `Data pelanggan ${req.params.id_vryx} diperbarui`);
        res.redirect('/admin/pelanggan?pesan=Data+pelanggan+diperbarui');
    } catch(e) { console.error(e); res.redirect('/admin/pelanggan?error=Gagal+edit+pelanggan'); }
});

app.post('/admin/pelanggan/:id_vryx/id-resmi', requireAdminManager, async (req, res) => {
    const idOfficial = normalizeIdVryx(req.body.id_pelanggan_starlite || '');
    try {
        if (idOfficial) {
            const exists = await pool.query('SELECT id_vryx FROM pelanggan WHERE (id_pelanggan_starlite=$1 OR id_vryx=$1) AND id_vryx<>$2', [idOfficial, req.params.id_vryx]);
            if (exists.rows.length) return res.redirect(`/admin/pelanggan/${encodeURIComponent(req.params.id_vryx)}?error=ID+resmi+sudah+digunakan`);
        }
        await pool.query('UPDATE pelanggan SET id_pelanggan_starlite=$1 WHERE id_vryx=$2', [idOfficial || null, req.params.id_vryx]);
        await pool.query('UPDATE prospects SET id_pelanggan_starlite=$1 WHERE kode_prospect=$2', [idOfficial || null, req.params.id_vryx]);
        await logActivity(req, 'update_official_customer_id', 'pelanggan', req.params.id_vryx, `ID resmi Starlite pelanggan ${req.params.id_vryx} diperbarui`, { id_pelanggan_starlite:idOfficial || null });
        res.redirect(`/admin/pelanggan/${encodeURIComponent(req.params.id_vryx)}?pesan=ID+resmi+Starlite+diperbarui`);
    } catch(e) { console.error(e); res.redirect(`/admin/pelanggan/${encodeURIComponent(req.params.id_vryx)}?error=Gagal+update+ID+resmi`); }
});

app.post('/admin/pelanggan/hapus/:id_vryx', requireProjectManager, async (req, res) => {
    try {
        await logActivity(req, 'delete_customer', 'pelanggan', req.params.id_vryx, `Pelanggan ${req.params.id_vryx} dihapus`);
        await pool.query('DELETE FROM pelanggan WHERE id_vryx=$1', [req.params.id_vryx]);
        res.redirect('/admin/pelanggan');
    } catch(e) { res.redirect('/admin/pelanggan'); }
});

app.get('/admin/pelanggan/:id_vryx', requireProjectManager, async (req, res) => {
    try {
        const [plRes, tiketRes] = await Promise.all([
            pool.query('SELECT * FROM pelanggan WHERE id_vryx=$1', [req.params.id_vryx]),
            pool.query('SELECT * FROM pengaduan WHERE id_vryx=$1 ORDER BY tanggal DESC', [req.params.id_vryx])
        ]);
        if (!plRes.rows.length) return res.redirect('/admin/pelanggan');
        const rawPl = plRes.rows[0];
        const pelanggan = { ...rawPl, tanggal_daftar: formatTgl(rawPl.tanggal_daftar), foto_rumah_signed_url: await getSignedUrl(rawPl.foto_rumah_path), foto_ktp_signed_url: await getSignedUrl(rawPl.foto_ktp_path) };
        const tikets = tiketRes.rows.map(t => ({ ...t, tanggal: formatTgl(t.tanggal), sla_status: slaWarning(t.sla_deadline, t.status) }));
        res.render('pelanggan-detail', { pelanggan, tikets, customerStatusLabel, formatRupiah, pesan:req.query.pesan||null, error:req.query.error||null, adminUser: req.session.adminUser, adminNama: req.session.adminNama, adminRole: req.session.adminRole, csrfToken: req.csrfToken() });
    } catch(e) { res.redirect('/admin/pelanggan'); }
});



// ============================================================
// v7 — SALES / CALON PELANGGAN, PEMASANGAN & NETWORK MAP
// ============================================================
app.get('/admin/calon-pelanggan', requireSalesAccess, async (req, res) => {
    try {
        const status = req.query.status || '';
        const q = sanitize(req.query.q || '');
        const params = [];
        let where = 'WHERE 1=1';
        if (req.session.adminRole === 'sales') { params.push(req.session.adminUser); where += ` AND p.created_by=$${params.length}`; }
        if (status) { params.push(status); where += ` AND p.status=$${params.length}`; }
        if (q) { params.push(`%${q.toLowerCase()}%`); where += ` AND (LOWER(p.nama) LIKE $${params.length} OR LOWER(p.kode_prospect) LIKE $${params.length} OR LOWER(COALESCE(p.no_hp,'')) LIKE $${params.length})`; }
        const statsParams = req.session.adminRole === 'sales' ? [req.session.adminUser] : [];
        const statsWhere = req.session.adminRole === 'sales' ? 'WHERE created_by=$1' : '';
        const [listRes, statsRes] = await Promise.all([
            pool.query(`SELECT p.*, u.nama AS teknisi_nama, io.kode_order, io.status AS order_status
                        FROM prospects p
                        LEFT JOIN installation_orders io ON io.prospect_id=p.id AND io.id=(SELECT MAX(id) FROM installation_orders WHERE prospect_id=p.id)
                        LEFT JOIN users u ON u.username=io.assigned_to
                        ${where} ORDER BY p.created_at DESC LIMIT 200`, params),
            pool.query(`SELECT status, COUNT(*)::int AS total FROM prospects ${statsWhere} GROUP BY status`, statsParams)
        ]);
        res.render('calon-pelanggan', { page:'calon', prospects:listRes.rows, stats:statsRes.rows, status, q, prospectStatusLabel, orderStatusLabel, formatTgl, paketDefaultLabel, formatRupiah, adminUser:req.session.adminUser, adminNama:req.session.adminNama, adminRole:req.session.adminRole, csrfToken:req.csrfToken(), pesan:req.query.pesan||null, error:req.query.error||null });
    } catch(e) { console.error(e); res.status(500).send('Gagal memuat calon pelanggan. Pastikan schema v7 sudah dijalankan.'); }
});

app.post('/admin/calon-pelanggan/tambah', requireSalesAccess, upload.fields([{name:'foto_ktp',maxCount:2},{name:'foto_rumah',maxCount:4},{name:'foto_patokan',maxCount:4}]), async (req, res) => {
    const { nama, no_hp, email, alamat, patokan, maps_url, latitude, longitude, area, catatan_sales } = req.body;
    if (!nama || !no_hp || !alamat) return res.redirect('/admin/calon-pelanggan?error=Nama+HP+alamat+wajib+diisi');
    try {
        const kode = await generateProspectCode();
        let ktp={}, rumah={}, patokanFile={};
        if (req.files?.foto_ktp?.[0]) ktp = await uploadToStorage(req.files.foto_ktp[0], kode, 'prospect/ktp');
        if (req.files?.foto_rumah?.[0]) rumah = await uploadToStorage(req.files.foto_rumah[0], kode, 'prospect/rumah');
        if (req.files?.foto_patokan?.[0]) patokanFile = await uploadToStorage(req.files.foto_patokan[0], kode, 'prospect/patokan');
        const coords = resolveCoordinates({ latitude, longitude, maps_url });
        const ins = await pool.query(`INSERT INTO prospects (kode_prospect,nama,no_hp,email,alamat,patokan,maps_url,latitude,longitude,paket_layanan,harga_bulanan,area,catatan_sales,foto_ktp_path,foto_ktp_name,foto_rumah_path,foto_rumah_name,foto_patokan_path,foto_patokan_name,created_by)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20) RETURNING *`,
            [kode, sanitize(nama), sanitize(no_hp), sanitize(email), sanitize(alamat), sanitize(patokan), sanitize(maps_url), coords.latitude, coords.longitude, DEFAULT_PACKAGE_NAME, DEFAULT_PACKAGE_PRICE, sanitize(area || 'AMBOWETAN'), sanitize(catatan_sales), ktp.path||null, ktp.name||null, rumah.path||null, rumah.name||null, patokanFile.path||null, patokanFile.name||null, req.session.adminUser]);
        await logActivity(req, 'create_prospect', 'prospect', ins.rows[0].id, `Calon pelanggan ${sanitize(nama)} dibuat`, { kode_prospect:kode });
        await notifyNewProspect(ins.rows[0]);
        res.redirect('/admin/calon-pelanggan?pesan=Calon+pelanggan+berhasil+ditambahkan');
    } catch(e) { console.error(e); res.redirect('/admin/calon-pelanggan?error=Gagal+tambah+calon+pelanggan'); }
});

app.get('/admin/calon-pelanggan/:id', requireSalesAccess, async (req, res) => {
    try {
        const [prRes, techRes, orderRes, networkRes] = await Promise.all([
            pool.query('SELECT * FROM prospects WHERE id=$1', [req.params.id]),
            pool.query("SELECT username,nama,no_hp,telegram_chat_id,area FROM users WHERE role='teknisi' AND aktif IS DISTINCT FROM FALSE ORDER BY nama"),
            pool.query('SELECT io.*, u.nama AS teknisi_nama FROM installation_orders io LEFT JOIN users u ON u.username=io.assigned_to WHERE io.prospect_id=$1 ORDER BY io.created_at DESC', [req.params.id]),
            pool.query('SELECT id,nama,tipe,area,latitude,longitude,total_ports,ports_available,ports_used,status_port FROM network_points WHERE aktif IS DISTINCT FROM FALSE ORDER BY nama LIMIT 500')
        ]);
        if (!prRes.rows.length) return res.redirect('/admin/calon-pelanggan');
        if (req.session.adminRole === 'sales' && prRes.rows[0].created_by !== req.session.adminUser) return res.redirect('/admin/calon-pelanggan?error=Akses+calon+pelanggan+dibatasi+ke+data+sendiri');
        const raw = prRes.rows[0];
        const fatOdpMaxDistance = Number(process.env.FAT_ODP_MAX_DISTANCE_M || 200);
        const nearestAll = await getNearestNetworkPoints(raw.latitude, raw.longitude, 20);
        const nearest = nearestAll.filter(p => Number.isFinite(Number(p.distance_m)) && Number(p.distance_m) <= fatOdpMaxDistance).slice(0, 8);
        const prospect = { ...raw, foto_ktp_signed_url: await getSignedUrl(raw.foto_ktp_path), foto_rumah_signed_url: await getSignedUrl(raw.foto_rumah_path), foto_patokan_signed_url: await getSignedUrl(raw.foto_patokan_path) };
        res.render('calon-detail', { page:'calon', prospect, teknisi:techRes.rows, orders:orderRes.rows, networkPoints:networkRes.rows, nearest, fatOdpMaxDistance, prospectStatusLabel, orderStatusLabel, formatTgl, formatMeters, formatRupiah, adminUser:req.session.adminUser, adminNama:req.session.adminNama, adminRole:req.session.adminRole, csrfToken:req.csrfToken(), pesan:req.query.pesan||null, error:req.query.error||null });
    } catch(e) { console.error(e); res.redirect('/admin/calon-pelanggan?error=Gagal+memuat+detail'); }
});

app.post('/admin/calon-pelanggan/hapus/:id', requireSalesAccess, async (req, res) => {
    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        const pr = await client.query('SELECT * FROM prospects WHERE id=$1 FOR UPDATE', [req.params.id]);
        if (!pr.rows.length) {
            await client.query('ROLLBACK');
            return res.redirect('/admin/calon-pelanggan?error=Prospect+tidak+ditemukan');
        }
        const prospect = pr.rows[0];
        if (req.session.adminRole === 'sales' && prospect.created_by !== req.session.adminUser) {
            await client.query('ROLLBACK');
            return res.redirect('/admin/calon-pelanggan?error=Akses+ditolak');
        }
        if (String(prospect.status || '').toUpperCase() === 'AKTIF') {
            await client.query('ROLLBACK');
            return res.redirect(`/admin/calon-pelanggan/${req.params.id}?error=Prospect+sudah+menjadi+pelanggan+aktif.+Hapus+dari+menu+Pelanggan+jika+memang+salah.`);
        }
        const orders = await client.query('SELECT id FROM installation_orders WHERE prospect_id=$1', [req.params.id]);
        const orderIds = orders.rows.map(r => r.id);
        if (orderIds.length) {
            await client.query(`UPDATE network_point_ports SET status='tersedia', installation_order_id=NULL, id_internal=NULL, reserved_by=NULL, updated_at=NOW() WHERE installation_order_id = ANY($1::int[])`, [orderIds]);
            await client.query(`UPDATE inventory_movements SET installation_order_id=NULL WHERE installation_order_id = ANY($1::int[])`, [orderIds]);
            await client.query(`UPDATE warehouse_ont_units SET installation_order_id=NULL, status=CASE WHEN status='TERPAKAI_PELANGGAN' THEN 'DIBAWA_TEKNISI' ELSE status END, updated_at=NOW() WHERE installation_order_id = ANY($1::int[])`, [orderIds]).catch(()=>{});
        }
        await client.query('UPDATE inventory_movements SET prospect_id=NULL WHERE prospect_id=$1', [req.params.id]);
        await client.query('DELETE FROM prospects WHERE id=$1', [req.params.id]);
        await client.query('COMMIT');
        await logActivity(req, 'delete_prospect', 'prospect', req.params.id, `Prospect ${prospect.kode_prospect} dihapus`, { kode_prospect: prospect.kode_prospect, nama: prospect.nama });
        res.redirect('/admin/calon-pelanggan?pesan=Prospect+berhasil+dihapus');
    } catch(e) {
        await client.query('ROLLBACK').catch(()=>{});
        console.error(e);
        res.redirect(`/admin/calon-pelanggan?error=${encodeURIComponent(e.message || 'Gagal hapus prospect')}`);
    } finally { client.release(); }
});

app.post('/admin/calon-pelanggan/:id/update-status', requireSalesAccess, async (req, res) => {
    const status = sanitize(req.body.status || '');
    const allowed = ['BARU','VALIDASI','SIAP_PASANG','DIJADWALKAN','PENDING','GAGAL_PASANG','BATAL'];
    if (!allowed.includes(status)) return res.redirect(`/admin/calon-pelanggan/${req.params.id}?error=Status+tidak+valid`);
    try {
        if (req.session.adminRole === 'sales') {
            const own = await pool.query('SELECT created_by FROM prospects WHERE id=$1', [req.params.id]);
            if (!own.rows.length || own.rows[0].created_by !== req.session.adminUser) return res.redirect('/admin/calon-pelanggan?error=Akses+ditolak');
        }
        await pool.query('UPDATE prospects SET status=$1, updated_at=NOW() WHERE id=$2', [status, req.params.id]);
        await logActivity(req, 'update_prospect_status', 'prospect', req.params.id, `Status calon pelanggan menjadi ${status}`);
        res.redirect(`/admin/calon-pelanggan/${req.params.id}?pesan=Status+diperbarui`);
    } catch(e) { res.redirect(`/admin/calon-pelanggan/${req.params.id}?error=Gagal+update+status`); }
});

app.post('/admin/calon-pelanggan/:id/validasi', requireSalesAccess, async (req, res) => {
    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        if (req.session.adminRole === 'sales') {
            const own = await client.query('SELECT created_by FROM prospects WHERE id=$1', [req.params.id]);
            if (!own.rows.length || own.rows[0].created_by !== req.session.adminUser) {
                await client.query('ROLLBACK');
                return res.redirect('/admin/calon-pelanggan?error=Akses+ditolak');
            }
        }
        const result = await validateProspectRecord(client, req.params.id, req.session.adminUser, sanitize(req.body.catatan_validasi));
        await client.query('COMMIT');
        await logActivity(req, 'validate_prospect_customer', 'prospect', req.params.id, `Validasi pelanggan ${result.prospect.kode_prospect}: ${result.currentStatus} → ${result.nextStatus}`);
        res.redirect(`/admin/calon-pelanggan/${req.params.id}?pesan=Pelanggan+berhasil+divalidasi`);
    } catch(e) {
        await client.query('ROLLBACK').catch(()=>{});
        console.error(e);
        res.redirect(`/admin/calon-pelanggan/${req.params.id}?error=${encodeURIComponent(e.message || 'Gagal validasi pelanggan')}`);
    } finally { client.release(); }
});

app.post('/admin/calon-pelanggan/:id/assign', requireProjectManager, async (req, res) => {
    const { assigned_to, jadwal_pemasangan, catatan_admin } = req.body;
    if (!assigned_to) return res.redirect(`/admin/calon-pelanggan/${req.params.id}?error=Teknisi+wajib+dipilih`);
    try {
        const [prRes, techRes] = await Promise.all([
            pool.query('SELECT * FROM prospects WHERE id=$1', [req.params.id]),
            pool.query("SELECT * FROM users WHERE username=$1 AND role='teknisi'", [assigned_to])
        ]);
        if (!prRes.rows.length || !techRes.rows.length) return res.redirect(`/admin/calon-pelanggan/${req.params.id}?error=Data+tidak+ditemukan`);
        const kode = await generateOrderCode();
        const ins = await pool.query(`INSERT INTO installation_orders (kode_order,prospect_id,assigned_to,status,jadwal_pemasangan,catatan_admin,created_by)
            VALUES ($1,$2,$3,'DIKIRIM',$4,$5,$6) RETURNING *`, [kode, req.params.id, assigned_to, jadwal_pemasangan || null, sanitize(catatan_admin), req.session.adminUser]);
        await pool.query(`UPDATE prospects SET status='DIKIRIM_TEKNISI', updated_at=NOW() WHERE id=$1`, [req.params.id]);
        await pool.query(`INSERT INTO installation_logs (order_id,action,status_baru,changed_by,catatan) VALUES ($1,'assign','DIKIRIM',$2,$3)`, [ins.rows[0].id, req.session.adminUser, `Order dikirim ke ${assigned_to}`]);
        await logActivity(req, 'assign_installation_order', 'installation_order', ins.rows[0].id, `Order pemasangan ${kode} dikirim ke ${assigned_to}`, { prospect_id:req.params.id });
        await notifyInstallationAssigned(ins.rows[0], prRes.rows[0], techRes.rows[0]);
        res.redirect(`/admin/pemasangan/${ins.rows[0].id}?pesan=Order+pemasangan+dikirim+ke+teknisi`);
    } catch(e) { console.error(e); res.redirect(`/admin/calon-pelanggan/${req.params.id}?error=Gagal+assign+pemasangan`); }
});

app.post('/admin/calon-pelanggan/:id/aktivasi', requireProjectManager, async (req, res) => {
    const idOfficial = normalizeIdVryx(req.body.id_pelanggan_starlite || '');
    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        const pr = await client.query('SELECT * FROM prospects WHERE id=$1 FOR UPDATE', [req.params.id]);
        if (!pr.rows.length) throw new Error('Prospect tidak ditemukan');
        const p = pr.rows[0];
        const internalId = p.kode_prospect;
        const existsInternal = await client.query('SELECT id_vryx FROM pelanggan WHERE id_vryx=$1', [internalId]);
        if (existsInternal.rows.length) throw new Error('Prospect ini sudah pernah diaktivasi');
        if (idOfficial) {
            const existsOfficial = await client.query('SELECT id_vryx FROM pelanggan WHERE id_pelanggan_starlite=$1 OR id_vryx=$1', [idOfficial]);
            if (existsOfficial.rows.length) throw new Error('ID resmi Starlite sudah digunakan');
        }
        await client.query(`INSERT INTO pelanggan (id_vryx,id_pelanggan_starlite,nama,no_hp,email,alamat,patokan,maps_url,latitude,longitude,paket_layanan,harga_bulanan,status_pelanggan,foto_rumah_path,foto_rumah_name,foto_ktp_path,foto_ktp_name,created_by)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,'aktif',$13,$14,$15,$16,$17)`,
            [internalId, idOfficial || null, p.nama, p.no_hp, p.email, p.alamat, p.patokan, p.maps_url, p.latitude, p.longitude, p.paket_layanan || DEFAULT_PACKAGE_NAME, p.harga_bulanan || DEFAULT_PACKAGE_PRICE, p.foto_rumah_path, p.foto_rumah_name, p.foto_ktp_path, p.foto_ktp_name, req.session.adminUser]);
        await client.query(`UPDATE prospects SET status='AKTIF', id_pelanggan_starlite=$1, activated_at=NOW(), updated_at=NOW() WHERE id=$2`, [idOfficial || null, req.params.id]);
        await client.query(`UPDATE installation_orders SET status='SELESAI', selesai_at=COALESCE(selesai_at,NOW()), updated_at=NOW() WHERE prospect_id=$1 AND status!='SELESAI'`, [req.params.id]);
        await client.query('COMMIT');
        const activeCustomer = await pool.query('SELECT * FROM pelanggan WHERE id_vryx=$1', [internalId]);
        if (activeCustomer.rows.length) await notifyNewCustomer(activeCustomer.rows[0]);
        const msg = idOfficial ? `Calon pelanggan diaktivasi menjadi ${internalId} / ${idOfficial}` : `Calon pelanggan diaktivasi menjadi ${internalId} tanpa ID resmi`;
        await logActivity(req, 'activate_customer_from_prospect', 'prospect', req.params.id, msg, { id_internal:internalId, id_pelanggan_starlite:idOfficial || null });
        res.redirect(`/admin/pelanggan/${encodeURIComponent(internalId)}?pesan=Pelanggan+berhasil+diaktivasi${idOfficial ? '' : '+tanpa+ID+resmi'}`);
    } catch(e) { await client.query('ROLLBACK').catch(()=>{}); console.error(e); res.redirect(`/admin/calon-pelanggan/${req.params.id}?error=${encodeURIComponent(e.message || 'Gagal aktivasi')}`); }
    finally { client.release(); }
});

app.get('/admin/pemasangan', requireProjectAccess, async (req, res) => {
    try {
        const status = sanitize(req.query.status || '');
        const view = sanitize(req.query.view || (status ? 'semua' : 'aktif'));
        const assigned = req.session.adminRole === 'teknisi' ? req.session.adminUser : sanitize(req.query.teknisi || '');
        const params=[]; let where='WHERE 1=1';
        const statsParams=[]; let statsWhere='WHERE 1=1';
        if (assigned) { statsParams.push(assigned); statsWhere += ` AND assigned_to=$${statsParams.length}`; }
        if (assigned) { params.push(assigned); where += ` AND io.assigned_to=$${params.length}`; }
        if (status) {
            params.push(status); where += ` AND io.status=$${params.length}`;
        } else {
            const viewStatusMap = {
                aktif: ['OPEN','DIKIRIM','DITERIMA','JALAN','ON_SITE','PROSES','MENUNGGU_AKTIVASI','ESKALASI'],
                baru: ['OPEN','DIKIRIM'],
                dikerjakan: ['DITERIMA','JALAN','ON_SITE','PROSES'],
                kendala: ['ESKALASI'],
                siap: ['MENUNGGU_AKTIVASI'],
                selesai: ['SELESAI'],
                batal: ['BATAL']
            };
            const list = viewStatusMap[view];
            if (list && view !== 'semua') {
                params.push(list);
                where += ` AND io.status = ANY($${params.length})`;
            }
        }
        const [ordersRes, techRes, statsRes] = await Promise.all([
            pool.query(`SELECT io.*, p.kode_prospect,p.nama,p.no_hp,p.alamat,p.maps_url,p.paket_layanan,p.harga_bulanan,p.status AS prospect_status,u.nama AS teknisi_nama
                        FROM installation_orders io
                        JOIN prospects p ON p.id=io.prospect_id
                        LEFT JOIN users u ON u.username=io.assigned_to
                        ${where}
                        ORDER BY CASE
                            WHEN io.status IN ('OPEN','DIKIRIM') THEN 1
                            WHEN io.status IN ('DITERIMA','JALAN','ON_SITE','PROSES','ESKALASI') THEN 2
                            WHEN io.status='MENUNGGU_AKTIVASI' THEN 3
                            WHEN io.status='SELESAI' THEN 4
                            ELSE 5 END,
                            io.updated_at DESC NULLS LAST, io.created_at DESC
                        LIMIT 200`, params),
            pool.query("SELECT username,nama FROM users WHERE role='teknisi' AND aktif IS DISTINCT FROM FALSE ORDER BY nama"),
            pool.query(`SELECT status, COUNT(*)::int AS total FROM installation_orders ${statsWhere} GROUP BY status`, statsParams)
        ]);
        res.render('pemasangan', { page:'pemasangan', orders:ordersRes.rows, teknisi:techRes.rows, stats:statsRes.rows, status, view, assigned, orderStatusLabel, prospectStatusLabel, isActiveOrderStatus, formatTgl, formatRupiah, adminUser:req.session.adminUser, adminNama:req.session.adminNama, adminRole:req.session.adminRole, csrfToken:req.csrfToken(), pesan:req.query.pesan||null, error:req.query.error||null });
    } catch(e) { console.error(e); res.status(500).send('Gagal memuat pemasangan.'); }
});

app.get('/admin/pemasangan/:id', requireProjectAccess, async (req, res) => {
    try {
        const [oRes, logRes, itemsRes, techRes] = await Promise.all([
            pool.query(`SELECT io.*, p.*, p.id AS prospect_id, io.id AS order_id, io.status AS order_status, io.created_at AS order_created_at, u.nama AS teknisi_nama, u.no_hp AS teknisi_hp
                        FROM installation_orders io JOIN prospects p ON p.id=io.prospect_id LEFT JOIN users u ON u.username=io.assigned_to WHERE io.id=$1`, [req.params.id]),
            pool.query('SELECT * FROM installation_logs WHERE order_id=$1 ORDER BY created_at DESC', [req.params.id]),
            pool.query('SELECT id,kode_barang,nama_barang,satuan,stok FROM inventory_items WHERE aktif IS DISTINCT FROM FALSE ORDER BY nama_barang LIMIT 300'),
            pool.query("SELECT username,nama,no_hp,area FROM users WHERE role='teknisi' AND aktif IS DISTINCT FROM FALSE ORDER BY nama")
        ]);
        if (!oRes.rows.length) return res.redirect('/admin/pemasangan');
        const order = oRes.rows[0];
        if (req.session.adminRole === 'teknisi' && order.assigned_to !== req.session.adminUser) return res.redirect('/admin/pemasangan');
        const fatOdpMaxDistance = Number(process.env.FAT_ODP_MAX_DISTANCE_M || 200);
        const nearestAll = await getNearestNetworkPoints(order.latitude, order.longitude, 20);
        const nearest = nearestAll.filter(p => Number.isFinite(Number(p.distance_m)) && Number(p.distance_m) <= fatOdpMaxDistance).slice(0, 8);
        const signed = {
            foto_ktp: await getSignedUrl(order.foto_ktp_path),
            foto_rumah: await getSignedUrl(order.foto_rumah_path),
            foto_patokan: await getSignedUrl(order.foto_patokan_path),
            foto_ont: await getSignedUrl(order.foto_ont_path),
            foto_redaman: await getSignedUrl(order.foto_redaman_path),
            foto_speedtest: await getSignedUrl(order.foto_speedtest_path),
            foto_instalasi: await getSignedUrl(order.foto_instalasi_path),
        };
        const checklist = parseChecklist(order.checklist);
        res.render('pemasangan-detail', { page:'pemasangan', order, logs:logRes.rows, nearest, fatOdpMaxDistance, inventoryItems:itemsRes.rows, teknisi:techRes.rows, signed, checklist, orderStatusLabel, prospectStatusLabel, isActiveOrderStatus, formatTgl, formatMeters, formatRupiah, adminUser:req.session.adminUser, adminNama:req.session.adminNama, adminRole:req.session.adminRole, csrfToken:req.csrfToken(), pesan:req.query.pesan||null, error:req.query.error||null });
    } catch(e) { console.error(e); res.redirect('/admin/pemasangan?error=Gagal+memuat+detail+order'); }
});

app.post('/admin/pemasangan/:id/validasi', requireProjectManager, async (req, res) => {
    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        const oRes = await client.query('SELECT id,kode_order,prospect_id FROM installation_orders WHERE id=$1 FOR UPDATE', [req.params.id]);
        if (!oRes.rows.length) {
            await client.query('ROLLBACK');
            return res.redirect('/admin/pemasangan?error=Order+tidak+ditemukan');
        }
        const order = oRes.rows[0];
        const result = await validateProspectRecord(client, order.prospect_id, req.session.adminUser, sanitize(req.body.catatan_validasi));
        await client.query(`INSERT INTO installation_logs (order_id,action,changed_by,catatan) VALUES ($1,'customer_validation',$2,$3)`, [req.params.id, req.session.adminUser, result.note]);
        await client.query('COMMIT');
        await logActivity(req, 'validate_customer_from_order', 'installation_order', req.params.id, `Validasi pelanggan dari ${order.kode_order}`);
        res.redirect(`/admin/pemasangan/${req.params.id}?pesan=Pelanggan+berhasil+divalidasi`);
    } catch(e) {
        await client.query('ROLLBACK').catch(()=>{});
        console.error(e);
        res.redirect(`/admin/pemasangan/${req.params.id}?error=${encodeURIComponent(e.message || 'Gagal validasi pelanggan')}`);
    } finally { client.release(); }
});

app.post('/admin/pemasangan/:id/status', requireProjectAccess, async (req, res) => {
    const status = sanitize(req.body.status || '');
    const allowed = ['DITERIMA','JALAN','ON_SITE','PROSES','MENUNGGU_AKTIVASI','SELESAI','ESKALASI','BATAL'];
    if (!allowed.includes(status)) return res.redirect(`/admin/pemasangan/${req.params.id}?error=Status+tidak+valid`);
    try {
        const ownRes = await pool.query('SELECT id,assigned_to FROM installation_orders WHERE id=$1', [req.params.id]);
        if (!ownRes.rows.length) return res.redirect('/admin/pemasangan');
        if (!ensureTechnicianOwnsOrder(req, ownRes.rows[0])) return res.redirect('/admin/pemasangan?error=Order+bukan+milik+teknisi+ini');
        const order = await updateInstallationStatus(req.params.id, status, req.session.adminUser, sanitize(req.body.catatan));
        if (order) {
            await pool.query(`UPDATE prospects SET status=$1, updated_at=NOW() WHERE id=$2 AND status IS DISTINCT FROM 'AKTIF'`, [prospectStatusFromOrderStatus(status), order.prospect_id]);
            await logActivity(req, 'update_installation_status', 'installation_order', req.params.id, `Status pemasangan menjadi ${status}`);
        }
        res.redirect(`/admin/pemasangan/${req.params.id}?pesan=Status+pemasangan+diperbarui`);
    } catch(e) { console.error(e); res.redirect(`/admin/pemasangan/${req.params.id}?error=Gagal+update+status`); }
});

app.post('/admin/pemasangan/:id/assign', requireProjectManager, async (req, res) => {
    const assignedTo = sanitize(req.body.assigned_to || '');
    const jadwal = req.body.jadwal_pemasangan || null;
    const catatan = sanitize(req.body.catatan_admin || '');
    if (!assignedTo) return res.redirect(`/admin/pemasangan/${req.params.id}?error=Teknisi+wajib+dipilih`);
    try {
        const [orderRes, techRes] = await Promise.all([
            pool.query(`SELECT io.*, p.kode_prospect,p.nama,p.no_hp,p.alamat,p.maps_url,p.paket_layanan,p.catatan_sales,p.status AS prospect_status
                        FROM installation_orders io JOIN prospects p ON p.id=io.prospect_id WHERE io.id=$1`, [req.params.id]),
            pool.query("SELECT * FROM users WHERE username=$1 AND role='teknisi' AND aktif IS DISTINCT FROM FALSE", [assignedTo])
        ]);
        if (!orderRes.rows.length) return res.redirect('/admin/pemasangan?error=Order+tidak+ditemukan');
        if (!techRes.rows.length) return res.redirect(`/admin/pemasangan/${req.params.id}?error=Teknisi+tidak+ditemukan`);
        const old = orderRes.rows[0];
        const nextStatus = ['OPEN','BATAL'].includes(String(old.status || '').toUpperCase()) ? 'DIKIRIM' : old.status;
        const upd = await pool.query(`UPDATE installation_orders
            SET assigned_to=$1, jadwal_pemasangan=$2, catatan_admin=$3, status=$4, updated_at=NOW()
            WHERE id=$5 RETURNING *`, [assignedTo, jadwal || old.jadwal_pemasangan || null, catatan || old.catatan_admin || null, nextStatus, req.params.id]);
        await pool.query(`UPDATE prospects SET status=$1, updated_at=NOW() WHERE id=$2 AND status IS DISTINCT FROM 'AKTIF'`, [prospectStatusFromOrderStatus(nextStatus), old.prospect_id]);
        await pool.query(`INSERT INTO installation_logs (order_id,action,status_baru,changed_by,catatan) VALUES ($1,'assign_update',$2,$3,$4)`, [req.params.id, nextStatus, req.session.adminUser, `Assign teknisi: ${old.assigned_to || '-'} → ${assignedTo}. ${catatan || ''}`]);
        await logActivity(req, 'reassign_installation_order', 'installation_order', req.params.id, `Order ${old.kode_order} diassign ke ${assignedTo}`);
        await notifyInstallationAssigned(upd.rows[0], { ...old, id: old.prospect_id }, techRes.rows[0]);
        res.redirect(`/admin/pemasangan/${req.params.id}?pesan=Assign+teknisi+berhasil+diperbarui`);
    } catch(e) { console.error(e); res.redirect(`/admin/pemasangan/${req.params.id}?error=Gagal+assign+teknisi`); }
});

app.post('/admin/pemasangan/:id/delete', requireProjectManager, async (req, res) => {
    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        const oRes = await client.query(`SELECT io.*, p.status AS prospect_status FROM installation_orders io JOIN prospects p ON p.id=io.prospect_id WHERE io.id=$1 FOR UPDATE`, [req.params.id]);
        if (!oRes.rows.length) { await client.query('ROLLBACK'); return res.redirect('/admin/pemasangan?error=Order+tidak+ditemukan'); }
        const order = oRes.rows[0];
        const oldPointRows = await client.query('SELECT DISTINCT network_point_id FROM network_point_ports WHERE installation_order_id=$1 AND network_point_id IS NOT NULL', [req.params.id]);
        await client.query(`UPDATE network_point_ports SET status='tersedia', installation_order_id=NULL, id_internal=NULL, reserved_by=NULL, updated_at=NOW() WHERE installation_order_id=$1`, [req.params.id]);
        await client.query(`UPDATE inventory_movements SET installation_order_id=NULL WHERE installation_order_id=$1`, [req.params.id]);
        await client.query(`UPDATE warehouse_ont_units SET installation_order_id=NULL, status=CASE WHEN status='TERPAKAI_PELANGGAN' THEN 'DIBAWA_TEKNISI' ELSE status END, updated_at=NOW() WHERE installation_order_id=$1`, [req.params.id]).catch(()=>{});
        await client.query('DELETE FROM installation_orders WHERE id=$1', [req.params.id]);
        for (const r of oldPointRows.rows) await syncNetworkPointPortUsage(client, r.network_point_id);
        if (order.prospect_status !== 'AKTIF') {
            const latest = await client.query('SELECT status FROM installation_orders WHERE prospect_id=$1 ORDER BY created_at DESC LIMIT 1', [order.prospect_id]);
            const nextProspectStatus = latest.rows.length ? prospectStatusFromOrderStatus(latest.rows[0].status) : 'SIAP_PASANG';
            await client.query('UPDATE prospects SET status=$1, updated_at=NOW() WHERE id=$2', [nextProspectStatus, order.prospect_id]);
        }
        await client.query('COMMIT');
        await logActivity(req, 'delete_installation_order', 'installation_order', req.params.id, `Order pemasangan ${order.kode_order} dihapus`, { prospect_id: order.prospect_id });
        res.redirect('/admin/pemasangan?pesan=Order+pemasangan+berhasil+dihapus');
    } catch(e) { await client.query('ROLLBACK').catch(()=>{}); console.error(e); res.redirect(`/admin/pemasangan/${req.params.id}?error=Gagal+hapus+order`); }
    finally { client.release(); }
});

app.post('/admin/pemasangan/:id/teknis', requireProjectAccess, upload.fields([{name:'foto_ont',maxCount:3},{name:'foto_redaman',maxCount:3},{name:'foto_speedtest',maxCount:3},{name:'foto_instalasi',maxCount:6}]), async (req, res) => {
    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        const current = await client.query(`SELECT io.*, p.kode_prospect FROM installation_orders io JOIN prospects p ON p.id=io.prospect_id WHERE io.id=$1 FOR UPDATE`, [req.params.id]);
        if (!current.rows.length) { await client.query('ROLLBACK'); return res.redirect('/admin/pemasangan'); }
        const cur = current.rows[0];
        if (!ensureTechnicianOwnsOrder(req, cur)) { await client.query('ROLLBACK'); return res.redirect('/admin/pemasangan?error=Order+bukan+milik+teknisi+ini'); }
        let fotoOnt={path:cur.foto_ont_path,name:cur.foto_ont_name}, fotoRed={path:cur.foto_redaman_path,name:cur.foto_redaman_name}, fotoSp={path:cur.foto_speedtest_path,name:cur.foto_speedtest_name}, fotoIns={path:cur.foto_instalasi_path,name:cur.foto_instalasi_name};
        if (req.files?.foto_ont?.[0]) fotoOnt = await uploadToStorage(req.files.foto_ont[0], req.params.id, 'installation/ont');
        if (req.files?.foto_redaman?.[0]) fotoRed = await uploadToStorage(req.files.foto_redaman[0], req.params.id, 'installation/redaman');
        if (req.files?.foto_speedtest?.[0]) fotoSp = await uploadToStorage(req.files.foto_speedtest[0], req.params.id, 'installation/speedtest');
        if (req.files?.foto_instalasi?.[0]) fotoIns = await uploadToStorage(req.files.foto_instalasi[0], req.params.id, 'installation/instalasi');
        // Checklist teknisi disederhanakan: tidak diwajibkan di UI, data lama tetap dipertahankan.
        const checklist = cur.checklist || {};
        const networkPointId = req.body.network_point_id || null;
        const portClean = normalizePortLabel(req.body.port);
        await reserveNetworkPointPort(client, { orderId:req.params.id, networkPointId, portLabel:portClean, actor:req.session.adminUser, idInternal:cur.kode_prospect });
        await client.query(`UPDATE installation_orders SET network_point_id=$1,fat_odp_name=$2,port=$3,jarak_meter=$4,panjang_kabel_meter=$5,sn_ont=$6,merk_ont=$7,mac_address=$8,redaman=$9,speedtest_result=$10,catatan_teknisi=$11,foto_ont_path=$12,foto_ont_name=$13,foto_redaman_path=$14,foto_redaman_name=$15,foto_speedtest_path=$16,foto_speedtest_name=$17,foto_instalasi_path=$18,foto_instalasi_name=$19,checklist=$20::jsonb,updated_at=NOW()
            WHERE id=$21`, [networkPointId, sanitize(req.body.fat_odp_name), portClean, parseOptionalNumber(req.body.jarak_meter), parseOptionalNumber(req.body.panjang_kabel_meter), sanitize(req.body.sn_ont), sanitize(req.body.merk_ont), sanitize(req.body.mac_address || cur.mac_address || ''), sanitize(req.body.redaman), sanitize(req.body.speedtest_result), sanitize(req.body.catatan_teknisi), fotoOnt.path||null, fotoOnt.name||null, fotoRed.path||null, fotoRed.name||null, fotoSp.path||null, fotoSp.name||null, fotoIns.path||null, fotoIns.name||null, JSON.stringify(checklist), req.params.id]);
        await client.query(`INSERT INTO installation_logs (order_id,action,changed_by,catatan) VALUES ($1,'technical_update',$2,$3)`, [req.params.id, req.session.adminUser, portClean ? `Data teknis diperbarui. Port ${portClean} dikunci/reserved.` : 'Data teknis pemasangan diperbarui']);
        await client.query('COMMIT');
        await logActivity(req, 'update_installation_technical', 'installation_order', req.params.id, 'Data teknis pemasangan diperbarui');
        res.redirect(`/admin/pemasangan/${req.params.id}?pesan=Data+teknis+berhasil+disimpan`);
    } catch(e) { await client.query('ROLLBACK').catch(()=>{}); console.error(e); res.redirect(`/admin/pemasangan/${req.params.id}?error=${encodeURIComponent(e.message || 'Gagal simpan data teknis')}`); }
    finally { client.release(); }
});

app.get('/admin/network-map', requireNetworkAccess, async (req, res) => {
    try {
        const [pointsRes, filesRes] = await Promise.all([
            pool.query('SELECT * FROM network_points ORDER BY created_at DESC LIMIT 500'),
            pool.query('SELECT * FROM network_files ORDER BY created_at DESC LIMIT 20')
        ]);
        res.render('network-map', { page:'network', points:pointsRes.rows, files:filesRes.rows, formatTgl, adminUser:req.session.adminUser, adminNama:req.session.adminNama, adminRole:req.session.adminRole, mapUploadMaxMb: MAP_UPLOAD_MAX_MB, csrfToken:req.csrfToken(), pesan:req.query.pesan||null, error:req.query.error||null });
    } catch(e) { console.error(e); res.status(500).send('Gagal memuat Network Map.'); }
});

app.post('/admin/network-map/import', requireNetworkManager, networkMapUpload, async (req, res) => {
    const { nama_file, area } = req.body;
    if (!req.file) return res.redirect('/admin/network-map?error=File+KML/KMZ+wajib+diupload');
    const client = await pool.connect();
    try {
        const kml = getKmlTextFromUpload(req.file);
        const points = parseKmlPoints(kml);
        await client.query('BEGIN');
        const fileRes = await client.query(`INSERT INTO network_files (nama_file,original_name,area,uploaded_by,total_points) VALUES ($1,$2,$3,$4,$5) RETURNING *`, [sanitize(nama_file || req.file.originalname), req.file.originalname, sanitize(area), req.session.adminUser, points.length]);
        for (const p of points) {
            await client.query(`INSERT INTO network_points (network_file_id,kode,nama,tipe,area,latitude,longitude,total_ports,ports_available,ports_used,status_port,raw_data,created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::jsonb,$13)`, [fileRes.rows[0].id, null, p.nama, p.tipe, sanitize(area), p.latitude, p.longitude, p.total_ports, p.ports_available, p.ports_used, p.status_port || 'aktif', JSON.stringify({ raw:p.raw }), req.session.adminUser]);
        }
        await client.query('COMMIT');
        await logActivity(req, 'import_network_kml', 'network_file', fileRes.rows[0].id, `Import ${points.length} titik jaringan dari ${req.file.originalname}`);
        res.redirect(`/admin/network-map?pesan=Import+berhasil:+${points.length}+titik`);
    } catch(e) { await client.query('ROLLBACK').catch(()=>{}); console.error(e); res.redirect('/admin/network-map?error=' + encodeURIComponent(e.message || 'Gagal import KML/KMZ')); }
    finally { client.release(); }
});

app.post('/admin/network-map/point/tambah', requireNetworkManager, async (req, res) => {
    const { nama, tipe, area, latitude, longitude, catatan, total_ports, ports_available, ports_used, status_port } = req.body;
    const coords = resolveCoordinates({ latitude, longitude, maps_url:'' });
    if (!nama || coords.latitude === null || coords.longitude === null) return res.redirect('/admin/network-map?error=Nama+dan+koordinat+wajib+valid');
    try {
        await pool.query(`INSERT INTO network_points (nama,tipe,area,latitude,longitude,total_ports,ports_available,ports_used,status_port,catatan,created_by) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`, [sanitize(nama), sanitize(tipe || 'FAT'), sanitize(area), coords.latitude, coords.longitude, parseOptionalNumber(total_ports), parseOptionalNumber(ports_available), parseOptionalNumber(ports_used), sanitize(status_port || 'aktif'), sanitize(catatan), req.session.adminUser]);
        res.redirect('/admin/network-map?pesan=Titik+jaringan+ditambahkan');
    } catch(e) { res.redirect('/admin/network-map?error=Gagal+tambah+titik'); }
});

// ============================================================
// HELPDESK MANUAL TICKET & TEKNISI MONITORING
// ============================================================
app.get('/admin/helpdesk', requireHelpdeskManager, async (req, res) => {
    try {
        const [
            pelangganRes,
            teknisiRes,
            tiketRes,
            prospectStatsRes,
            orderStatsRes,
            ticketStatsRes,
            priorityStatsRes,
            dailyRes,
            priorityListRes,
            orderQueueRes,
            activityRes,
            techMonitorRes
        ] = await Promise.all([
            pool.query('SELECT id_vryx,nama,no_hp,alamat,maps_url,paket_layanan,status_pelanggan FROM pelanggan ORDER BY tanggal_daftar DESC LIMIT 500'),
            pool.query("SELECT username,nama,no_hp,telegram_chat_id FROM users WHERE role='teknisi' AND aktif IS DISTINCT FROM FALSE ORDER BY nama"),
            pool.query(`SELECT p.id,p.kode_tiket,p.id_vryx,pl.nama,pl.no_hp,p.kategori,p.keluhan,p.status,p.prioritas,p.assigned_to,p.channel,p.sla_deadline,p.tanggal
                        FROM pengaduan p JOIN pelanggan pl ON p.id_vryx=pl.id_vryx
                        ORDER BY p.tanggal DESC LIMIT 50`),
            pool.query(`SELECT status, COUNT(*)::int AS total FROM prospects GROUP BY status`),
            pool.query(`SELECT status, COUNT(*)::int AS total FROM installation_orders GROUP BY status`),
            pool.query(`SELECT status, COUNT(*)::int AS total FROM pengaduan GROUP BY status`),
            pool.query(`SELECT prioritas, COUNT(*)::int AS total FROM pengaduan WHERE status IS DISTINCT FROM 'Selesai' GROUP BY prioritas`),
            pool.query(`SELECT
                (SELECT COUNT(*)::int FROM prospects WHERE created_at::date=CURRENT_DATE) AS prospect_hari_ini,
                (SELECT COUNT(*)::int FROM installation_orders WHERE created_at::date=CURRENT_DATE) AS order_hari_ini,
                (SELECT COUNT(*)::int FROM pengaduan WHERE tanggal::date=CURRENT_DATE) AS tiket_hari_ini,
                (SELECT COUNT(*)::int FROM pelanggan WHERE tanggal_daftar::date=CURRENT_DATE) AS pelanggan_hari_ini`),
            pool.query(`SELECT 'prospect' AS tipe, p.id::text AS id, p.kode_prospect AS kode, p.nama, p.no_hp, p.status, p.created_at AS waktu, NULL::text AS assigned_to, NULL::text AS teknisi_nama, p.alamat
                        FROM prospects p
                        WHERE p.status IN ('BARU','VALIDASI','SIAP_PASANG','PENDING')
                        UNION ALL
                        SELECT 'order' AS tipe, io.id::text AS id, io.kode_order AS kode, p.nama, p.no_hp, io.status, COALESCE(io.updated_at, io.created_at) AS waktu, io.assigned_to, u.nama AS teknisi_nama, p.alamat
                        FROM installation_orders io
                        JOIN prospects p ON p.id=io.prospect_id
                        LEFT JOIN users u ON u.username=io.assigned_to
                        WHERE io.status IN ('OPEN','DIKIRIM','DITERIMA','JALAN','ON_SITE','PROSES','ESKALASI','MENUNGGU_AKTIVASI')
                        UNION ALL
                        SELECT 'tiket' AS tipe, pg.id::text AS id, COALESCE(pg.kode_tiket, '#'||pg.id::text) AS kode, pl.nama, pl.no_hp, pg.status, pg.tanggal AS waktu, pg.assigned_to, u.nama AS teknisi_nama, pg.keluhan AS alamat
                        FROM pengaduan pg
                        JOIN pelanggan pl ON pl.id_vryx=pg.id_vryx
                        LEFT JOIN users u ON u.username=pg.assigned_to
                        WHERE pg.status IS DISTINCT FROM 'Selesai'
                        ORDER BY waktu DESC LIMIT 12`),
            pool.query(`SELECT io.*, p.kode_prospect,p.nama,p.no_hp,p.alamat,p.maps_url,p.paket_layanan,u.nama AS teknisi_nama
                        FROM installation_orders io
                        JOIN prospects p ON p.id=io.prospect_id
                        LEFT JOIN users u ON u.username=io.assigned_to
                        WHERE io.status IN ('OPEN','DIKIRIM','DITERIMA','JALAN','ON_SITE','PROSES','ESKALASI','MENUNGGU_AKTIVASI')
                        ORDER BY CASE
                          WHEN io.status='ESKALASI' THEN 1
                          WHEN io.status='OPEN' THEN 2
                          WHEN io.status='DIKIRIM' THEN 3
                          WHEN io.status IN ('JALAN','ON_SITE','PROSES') THEN 4
                          WHEN io.status='MENUNGGU_AKTIVASI' THEN 5
                          ELSE 6 END,
                          COALESCE(io.updated_at, io.created_at) DESC
                        LIMIT 10`),
            pool.query(`SELECT id,actor_user,actor_role,action,entity_type,entity_id,description,created_at
                        FROM activity_log
                        ORDER BY created_at DESC LIMIT 12`),
            pool.query(`SELECT u.username,u.nama,u.no_hp,u.area,
                        COUNT(io.id) FILTER (WHERE io.status IN ('DIKIRIM','DITERIMA','JALAN','ON_SITE','PROSES','ESKALASI'))::int AS order_aktif,
                        COUNT(io.id) FILTER (WHERE io.status='ESKALASI')::int AS kendala,
                        COUNT(io.id) FILTER (WHERE io.status='MENUNGGU_AKTIVASI')::int AS siap_aktivasi
                        FROM users u
                        LEFT JOIN installation_orders io ON io.assigned_to=u.username
                        WHERE u.role='teknisi' AND u.aktif IS DISTINCT FROM FALSE
                        GROUP BY u.username,u.nama,u.no_hp,u.area
                        ORDER BY order_aktif DESC, u.nama LIMIT 10`)
        ]);
        const byStatus = rows => rows.reduce((acc, r) => { acc[String(r.status || r.prioritas || '').toUpperCase()] = Number(r.total || 0); return acc; }, {});
        const prospectStats = byStatus(prospectStatsRes.rows);
        const orderStats = byStatus(orderStatsRes.rows);
        const ticketStats = byStatus(ticketStatsRes.rows);
        const priorityStats = priorityStatsRes.rows.reduce((acc, r) => { acc[String(r.prioritas || '').toUpperCase()] = Number(r.total || 0); return acc; }, {});
        const nocStats = {
            prospectBaru: prospectStats.BARU || 0,
            followUp: (prospectStats.VALIDASI || 0) + (prospectStats.PENDING || 0),
            belumAssign: orderStats.OPEN || 0,
            teknisiJalan: (orderStats.DIKIRIM || 0) + (orderStats.DITERIMA || 0) + (orderStats.JALAN || 0) + (orderStats.ON_SITE || 0) + (orderStats.PROSES || 0),
            kendala: (orderStats.ESKALASI || 0) + (ticketStats.ESKALASI || 0),
            siapAktivasi: (orderStats.MENUNGGU_AKTIVASI || 0) + (prospectStats.MENUNGGU_AKTIVASI || 0),
            gangguanAktif: Object.entries(ticketStats).filter(([k]) => k !== 'SELESAI').reduce((sum, [, v]) => sum + Number(v || 0), 0),
            critical: (priorityStats.CRITICAL || 0) + (priorityStats.HIGH || 0)
        };
        const dailyStats = dailyRes.rows[0] || { prospect_hari_ini:0, order_hari_ini:0, tiket_hari_ini:0, pelanggan_hari_ini:0 };
        const tiketRows = tiketRes.rows.map(t => ({...t, tanggal_raw:t.tanggal, tanggal: formatTgl(t.tanggal)}));
        const priorityItems = priorityListRes.rows.map(x => ({ ...x, waktu_label: formatTgl(x.waktu) }));
        const orderQueue = orderQueueRes.rows.map(x => ({ ...x, waktu_label: formatTgl(x.updated_at || x.created_at), jadwal_label: x.jadwal_pemasangan ? formatTgl(x.jadwal_pemasangan) : null }));
        const activities = activityRes.rows.map(a => ({ ...a, created_at_label: formatTgl(a.created_at) }));
        res.render('helpdesk', {
            page:'helpdesk', pelanggan: pelangganRes.rows, teknisi: teknisiRes.rows, tiket: tiketRows,
            nocStats, dailyStats, prospectStats, orderStats, ticketStats, priorityStats,
            priorityItems, orderQueue, activities, techMonitor: techMonitorRes.rows,
            prospectStatusLabel, orderStatusLabel, customerStatusLabel, formatTgl,
            adminUser:req.session.adminUser, adminNama:req.session.adminNama, adminRole:req.session.adminRole,
            csrfToken:req.csrfToken(), pesan:req.query.pesan||null, error:req.query.error||null
        });
    } catch(e) { console.error(e); res.status(500).send('Gagal memuat helpdesk.'); }
});

app.post('/admin/helpdesk/tiket', requireHelpdeskManager, upload.single('attachment'), async (req, res) => {
    const { id_vryx, keluhan, kategori, prioritas, assigned_to, sla_deadline } = req.body;
    if (!id_vryx || !keluhan) return res.redirect('/admin/helpdesk?error=Pelanggan+dan+keluhan+wajib+diisi');
    try {
        const pelanggan = await findCustomerByLookup(id_vryx);
        if (!pelanggan) return res.redirect('/admin/helpdesk?error=Pelanggan+tidak+ditemukan');
        const pl = { rows:[pelanggan] };
        if (assigned_to) {
            const techCheck = await pool.query("SELECT username FROM users WHERE username=$1 AND role='teknisi' AND aktif IS DISTINCT FROM FALSE", [assigned_to]);
            if (!techCheck.rows.length) return res.redirect('/admin/helpdesk?error=Teknisi+tidak+valid');
        }
        const prio = prioritySanitize(prioritas || 'Medium');
        const deadline = sla_deadline ? new Date(sla_deadline) : calculateSlaDeadline(prio);
        const result = await pool.query(`INSERT INTO pengaduan (kode_tiket,id_vryx,keluhan,kategori,prioritas,assigned_to,channel,created_by,status,sla_deadline)
            VALUES ($1,$2,$3,$4,$5,$6,'helpdesk',$7,$8,$9) RETURNING *`,
            ['ST-' + Date.now().toString().slice(-8), pelanggan.id_vryx, sanitize(keluhan), kategori||'Gangguan Internet', prio, assigned_to||null, req.session.adminUser, assigned_to?'Proses':'Pending', deadline]);
        const tiket = result.rows[0];
        if (req.file) {
            const up = await uploadToStorage(req.file, tiket.id, 'tiket');
            await pool.query('UPDATE pengaduan SET attachment_path=$1, attachment_name=$2 WHERE id=$3', [up.path, up.name, tiket.id]);
            await pool.query('INSERT INTO lampiran_tiket (tiket_id,storage_path,file_name,mime_type,uploaded_by) VALUES ($1,$2,$3,$4,$5)', [tiket.id, up.path, up.name, up.mime, req.session.adminUser]);
        }
        await pool.query('INSERT INTO tiket_log (tiket_id,action,status_lama,status_baru,changed_by,catatan) VALUES ($1,$2,$3,$4,$5,$6)', [tiket.id,'create_manual',null,tiket.status,req.session.adminUser,'Tiket dibuat dari Helpdesk N.O.C Center']);
        await logActivity(req, 'create_manual_ticket', 'tiket', tiket.id, `Tiket manual #${tiket.id} dibuat dari Helpdesk N.O.C`, { id_vryx: pelanggan.id_vryx, lookup_id: id_vryx, assigned_to: assigned_to || null });
        await notifyNewTicket(pl.rows[0], tiket);
        if (assigned_to) {
            const tech = await pool.query("SELECT * FROM users WHERE username=$1 AND role='teknisi'", [assigned_to]);
            if (tech.rows.length) await notifyTechnicianAssigned(tech.rows[0], pl.rows[0], tiket);
        }
        res.redirect('/admin/helpdesk?pesan=Tiket+manual+berhasil+dibuat');
    } catch(e) { console.error(e); res.redirect('/admin/helpdesk?error=Gagal+buat+tiket'); }
});


app.get('/admin/teknisi', requireProjectManager, async (req, res) => {
    try {
        const [summaryRes, result, pendingRes, kodeRes, activeOrdersRes, activeTicketsRes, alertsRes, materialsRes, timelineRes] = await Promise.all([
            pool.query(`SELECT
                (SELECT COUNT(*)::int FROM users WHERE role='teknisi' AND aktif IS TRUE) AS teknisi_aktif,
                (SELECT COUNT(*)::int FROM installation_orders WHERE status IN ('DIKIRIM','DITERIMA','JALAN','ON_SITE','PROSES','MENUNGGU_AKTIVASI')) AS order_aktif,
                (SELECT COUNT(*)::int FROM installation_orders WHERE status='JALAN') AS sedang_jalan,
                (SELECT COUNT(*)::int FROM installation_orders WHERE status='ON_SITE') AS on_site,
                (SELECT COUNT(*)::int FROM installation_orders WHERE status='PROSES') AS pengerjaan,
                (SELECT COUNT(*)::int FROM installation_orders WHERE status='ESKALASI') +
                (SELECT COUNT(*)::int FROM pengaduan WHERE status='Eskalasi') AS kendala,
                (SELECT COUNT(*)::int FROM installation_orders WHERE status='SELESAI' AND selesai_at::date=CURRENT_DATE) AS selesai_hari_ini,
                (SELECT COUNT(*)::int FROM installation_orders WHERE status IN ('DIKIRIM','DITERIMA','JALAN','ON_SITE','PROSES') AND COALESCE(updated_at,created_at) < NOW() - INTERVAL '2 hours') AS belum_update,
                (SELECT COUNT(*)::int FROM pengaduan WHERE status!='Selesai' AND assigned_to IS NOT NULL) AS tiket_aktif
            `),
            pool.query(`SELECT u.id,u.username,u.nama,u.no_hp,u.telegram_chat_id,u.aktif,u.area,
                COUNT(DISTINCT p.id) AS total_tiket,
                COUNT(DISTINCT p.id) FILTER (WHERE p.status!='Selesai') AS tiket_aktif,
                COUNT(DISTINCT io.id) AS total_order,
                COUNT(DISTINCT io.id) FILTER (WHERE io.status IN ('DIKIRIM','DITERIMA','JALAN','ON_SITE','PROSES','MENUNGGU_AKTIVASI')) AS order_aktif,
                COUNT(DISTINCT io.id) FILTER (WHERE io.status='SELESAI' AND io.selesai_at::date=CURRENT_DATE) AS selesai_hari_ini,
                COUNT(DISTINCT io.id) FILTER (WHERE io.status='ESKALASI') AS order_kendala,
                COUNT(DISTINCT io.id) FILTER (WHERE io.status IN ('DIKIRIM','DITERIMA','JALAN','ON_SITE','PROSES') AND COALESCE(io.updated_at,io.created_at) < NOW() - INTERVAL '2 hours') AS order_belum_update,
                COALESCE(MAX(io.updated_at), MAX(io.created_at), MAX(p.tanggal), u.created_at) AS last_update,
                COUNT(DISTINCT wou.id) FILTER (WHERE wou.status='DIBAWA_TEKNISI') AS ont_dibawa
                FROM users u
                LEFT JOIN pengaduan p ON p.assigned_to=u.username
                LEFT JOIN installation_orders io ON io.assigned_to=u.username
                LEFT JOIN warehouse_ont_units wou ON wou.teknisi_username=u.username
                WHERE u.role='teknisi'
                GROUP BY u.id,u.username,u.nama,u.no_hp,u.telegram_chat_id,u.aktif,u.area,u.created_at
                ORDER BY u.aktif DESC, order_kendala DESC, order_aktif DESC, u.nama`),
            pool.query(`SELECT id,username,nama,no_hp,telegram_chat_id,area,created_at FROM users WHERE role='teknisi' AND aktif IS FALSE ORDER BY created_at DESC`),
            pool.query(`SELECT * FROM teknisi_registration_codes ORDER BY created_at DESC LIMIT 8`),
            pool.query(`SELECT io.id,io.kode_order,io.status,io.assigned_to,io.updated_at,io.created_at,io.jadwal_pemasangan,
                    p.nama AS pelanggan_nama,p.no_hp,p.area,p.alamat,u.nama AS teknisi_nama
                FROM installation_orders io
                LEFT JOIN prospects p ON p.id=io.prospect_id
                LEFT JOIN users u ON u.username=io.assigned_to
                WHERE io.status IN ('DIKIRIM','DITERIMA','JALAN','ON_SITE','PROSES','MENUNGGU_AKTIVASI','ESKALASI')
                ORDER BY CASE io.status WHEN 'ESKALASI' THEN 0 WHEN 'ON_SITE' THEN 1 WHEN 'PROSES' THEN 2 WHEN 'JALAN' THEN 3 WHEN 'DIKIRIM' THEN 4 WHEN 'DITERIMA' THEN 5 WHEN 'MENUNGGU_AKTIVASI' THEN 6 ELSE 7 END,
                    COALESCE(io.updated_at,io.created_at) ASC
                LIMIT 24`),
            pool.query(`SELECT pg.id,pg.kode_tiket,pg.status,pg.prioritas,pg.assigned_to,pg.tanggal,pg.sla_deadline,pg.keluhan,
                    pl.nama AS pelanggan_nama,pl.no_hp,pl.alamat,u.nama AS teknisi_nama
                FROM pengaduan pg
                LEFT JOIN pelanggan pl ON pl.id_vryx=pg.id_vryx
                LEFT JOIN users u ON u.username=pg.assigned_to
                WHERE pg.status!='Selesai' AND pg.assigned_to IS NOT NULL
                ORDER BY CASE pg.prioritas WHEN 'Critical' THEN 0 WHEN 'High' THEN 1 WHEN 'Medium' THEN 2 ELSE 3 END, pg.tanggal ASC
                LIMIT 18`),
            pool.query(`SELECT 'order' AS tipe, io.id::text AS id, io.kode_order AS kode, io.status, io.assigned_to, u.nama AS teknisi_nama,
                    p.nama AS pelanggan_nama, COALESCE(io.updated_at,io.created_at) AS waktu,
                    CASE WHEN io.status='ESKALASI' THEN 'Kendala order pemasangan'
                         WHEN COALESCE(io.updated_at,io.created_at) < NOW() - INTERVAL '2 hours' THEN 'Belum update lebih dari 2 jam'
                         WHEN io.status='MENUNGGU_AKTIVASI' THEN 'Selesai teknisi, menunggu aktivasi'
                         ELSE 'Perlu dipantau' END AS alasan,
                    CASE WHEN io.status='ESKALASI' THEN 1 WHEN COALESCE(io.updated_at,io.created_at) < NOW() - INTERVAL '2 hours' THEN 2 ELSE 3 END AS priority
                FROM installation_orders io
                LEFT JOIN prospects p ON p.id=io.prospect_id
                LEFT JOIN users u ON u.username=io.assigned_to
                WHERE io.status IN ('DIKIRIM','DITERIMA','JALAN','ON_SITE','PROSES','MENUNGGU_AKTIVASI','ESKALASI')
                  AND (io.status='ESKALASI' OR io.status='MENUNGGU_AKTIVASI' OR COALESCE(io.updated_at,io.created_at) < NOW() - INTERVAL '2 hours')
                UNION ALL
                SELECT 'tiket' AS tipe, pg.id::text AS id, pg.kode_tiket AS kode, pg.status, pg.assigned_to, u.nama AS teknisi_nama,
                    pl.nama AS pelanggan_nama, pg.tanggal AS waktu,
                    CASE WHEN pg.status='Eskalasi' THEN 'Kendala gangguan'
                         WHEN pg.sla_deadline<NOW() THEN 'Tiket melewati SLA'
                         ELSE 'Gangguan aktif' END AS alasan,
                    CASE WHEN pg.status='Eskalasi' OR pg.sla_deadline<NOW() THEN 1 ELSE 3 END AS priority
                FROM pengaduan pg
                LEFT JOIN pelanggan pl ON pl.id_vryx=pg.id_vryx
                LEFT JOIN users u ON u.username=pg.assigned_to
                WHERE pg.status!='Selesai' AND pg.assigned_to IS NOT NULL AND (pg.status='Eskalasi' OR pg.sla_deadline<NOW())
                ORDER BY priority ASC, waktu ASC
                LIMIT 14`),
            pool.query(`SELECT m.teknisi_username,u.nama AS teknisi_nama,i.nama_barang,i.satuan,
                    SUM(CASE WHEN m.tipe='keluar' THEN m.jumlah ELSE 0 END)::numeric AS total_keluar,
                    MAX(m.created_at) AS last_movement
                FROM inventory_movements m
                JOIN inventory_items i ON i.id=m.item_id
                LEFT JOIN users u ON u.username=m.teknisi_username
                WHERE m.teknisi_username IS NOT NULL AND m.tipe='keluar'
                GROUP BY m.teknisi_username,u.nama,i.nama_barang,i.satuan
                ORDER BY last_movement DESC
                LIMIT 36`),
            pool.query(`SELECT actor_user,actor_role,action,entity_type,entity_id,description,created_at
                FROM activity_log
                WHERE actor_role='teknisi' OR action ILIKE '%teknisi%' OR action ILIKE '%install%'
                ORDER BY created_at DESC
                LIMIT 18`)
        ]);
        res.render('teknisi', {
            page:'teknisi',
            summary: summaryRes.rows[0] || {},
            teknisi: result.rows,
            pending: pendingRes.rows,
            kodeDaftar: kodeRes.rows,
            activeOrders: activeOrdersRes.rows,
            activeTickets: activeTicketsRes.rows,
            alerts: alertsRes.rows,
            materials: materialsRes.rows,
            timeline: timelineRes.rows,
            adminUser:req.session.adminUser,
            adminNama:req.session.adminNama,
            adminRole:req.session.adminRole,
            csrfToken:req.csrfToken(),
            pesan:req.query.pesan||null,
            error:req.query.error||null
        });
    } catch(e) { console.error(e); res.status(500).send('Gagal memuat teknisi.'); }
});

app.post('/admin/teknisi/kode', requireAdminManager, async (req, res) => {
    try {
        const kode = 'STL-TECH-' + Math.floor(1000 + Math.random()*9000);
        const expiredAt = new Date(Date.now() + 7*24*60*60*1000);
        await pool.query(`INSERT INTO teknisi_registration_codes (kode,created_by,expired_at) VALUES ($1,$2,$3)`, [kode, req.session.adminUser, expiredAt]);
        await logActivity(req, 'create_technician_code', 'teknisi_registration_code', kode, `Kode daftar teknisi ${kode} dibuat`);
        res.redirect('/admin/teknisi?pesan=Kode+daftar+teknisi+dibuat:+ '+encodeURIComponent(kode));
    } catch(e) { console.error(e); res.redirect('/admin/teknisi?error=Gagal+buat+kode+daftar'); }
});

app.post('/admin/teknisi/approve/:id', requireSuperadmin, async (req, res) => {
    try {
        const r = await pool.query(`UPDATE users SET aktif=TRUE WHERE id=$1 AND role='teknisi' RETURNING *`, [req.params.id]);
        if (r.rows.length) {
            await logActivity(req, 'approve_technician', 'users', r.rows[0].username, `Teknisi ${r.rows[0].nama || r.rows[0].username} diapprove`);
            if (r.rows[0].telegram_chat_id) await sendTelegramNotify(r.rows[0].telegram_chat_id, `✅ Pendaftaran teknisi ${telegramSafe(APP_NAME)} sudah disetujui.\n\nKetik /tiket untuk melihat order gangguan.`, 'teknisi_approved');
        }
        res.redirect('/admin/teknisi?pesan=Teknisi+diapprove');
    } catch(e) { res.redirect('/admin/teknisi?error=Gagal+approve+teknisi'); }
});

app.post('/admin/teknisi/tolak/:id', requireSuperadmin, async (req, res) => {
    try {
        const r = await pool.query(`DELETE FROM users WHERE id=$1 AND role='teknisi' AND aktif IS FALSE RETURNING *`, [req.params.id]);
        if (r.rows.length && r.rows[0].telegram_chat_id) await sendTelegramNotify(r.rows[0].telegram_chat_id, `❌ Pendaftaran teknisi ${telegramSafe(APP_NAME)} ditolak. Hubungi admin.`, 'teknisi_rejected');
        res.redirect('/admin/teknisi?pesan=Pendaftaran+teknisi+ditolak');
    } catch(e) { res.redirect('/admin/teknisi?error=Gagal+tolak+teknisi'); }
});

// ============================================================
// LAPORAN
// ============================================================
function getReportRange(period, fromRaw, toRaw) {
    const now = new Date();
    const startOfDay = d => new Date(d.getFullYear(), d.getMonth(), d.getDate());
    let start, end, label;
    if (period === 'today') {
        start = startOfDay(now);
        end = new Date(start); end.setDate(end.getDate() + 1);
        label = 'Hari Ini';
    } else if (period === '7d') {
        end = startOfDay(now); end.setDate(end.getDate() + 1);
        start = new Date(end); start.setDate(start.getDate() - 7);
        label = '7 Hari Terakhir';
    } else if (period === 'last_month') {
        start = new Date(now.getFullYear(), now.getMonth() - 1, 1);
        end = new Date(now.getFullYear(), now.getMonth(), 1);
        label = 'Bulan Lalu';
    } else if (period === 'custom' && fromRaw && toRaw) {
        start = new Date(fromRaw + 'T00:00:00');
        end = new Date(toRaw + 'T23:59:59');
        if (Number.isNaN(start.getTime()) || Number.isNaN(end.getTime())) {
            start = new Date(now.getFullYear(), now.getMonth(), 1);
            end = new Date(now.getFullYear(), now.getMonth() + 1, 1);
            label = 'Bulan Ini';
        } else {
            label = `${fromRaw} s/d ${toRaw}`;
        }
    } else {
        start = new Date(now.getFullYear(), now.getMonth(), 1);
        end = new Date(now.getFullYear(), now.getMonth() + 1, 1);
        label = 'Bulan Ini';
    }
    return { start, end, label };
}

app.get('/admin/laporan', requireProjectManager, async (req, res) => {
    try {
        const period = ['today','7d','month','last_month','custom'].includes(req.query.period) ? req.query.period : 'month';
        const range = getReportRange(period, req.query.from, req.query.to);
        const params = [range.start, range.end];

        const [
            mainRes,
            customerStatusRes,
            prospectStatusRes,
            orderStatusRes,
            techPerfRes,
            warehouseLowRes,
            warehouseSummaryRes,
            gangguanStatusRes,
            gangguanKategoriRes,
            trendRes,
            orderTrendRes,
            urgentRes
        ] = await Promise.all([
            pool.query(`SELECT
                (SELECT COUNT(*)::int FROM pelanggan WHERE status_pelanggan='aktif') AS pelanggan_aktif,
                (SELECT COUNT(*)::int FROM pelanggan WHERE status_pelanggan='aktif' AND (id_pelanggan_starlite IS NULL OR TRIM(COALESCE(id_pelanggan_starlite,''))='')) AS pelanggan_tanpa_id,
                (SELECT COUNT(*)::int FROM pelanggan WHERE tanggal_daftar >= $1 AND tanggal_daftar < $2) AS pelanggan_baru,
                (SELECT COALESCE(SUM(COALESCE(harga_bulanan,100000)),0)::numeric FROM pelanggan WHERE status_pelanggan='aktif') AS estimasi_mrr,
                (SELECT COUNT(*)::int FROM prospects WHERE created_at >= $1 AND created_at < $2) AS prospect_masuk,
                (SELECT COUNT(*)::int FROM prospects WHERE status='AKTIF' AND COALESCE(activated_at, updated_at, created_at) >= $1 AND COALESCE(activated_at, updated_at, created_at) < $2) AS prospect_aktif,
                (SELECT COUNT(*)::int FROM installation_orders WHERE created_at >= $1 AND created_at < $2) AS order_masuk,
                (SELECT COUNT(*)::int FROM installation_orders WHERE status='SELESAI' AND COALESCE(selesai_at, updated_at) >= $1 AND COALESCE(selesai_at, updated_at) < $2) AS order_selesai,
                (SELECT COUNT(*)::int FROM installation_orders WHERE status IN ('OPEN','DIKIRIM','DITERIMA','JALAN','ON_SITE','PROSES','MENUNGGU_AKTIVASI','ESKALASI')) AS order_aktif,
                (SELECT COUNT(*)::int FROM pengaduan WHERE tanggal >= $1 AND tanggal < $2) AS gangguan_masuk,
                (SELECT COUNT(*)::int FROM pengaduan WHERE status NOT IN ('Selesai','Dibatalkan')) AS gangguan_aktif,
                (SELECT COUNT(*)::int FROM pengaduan WHERE sla_deadline < NOW() AND status NOT IN ('Selesai','Dibatalkan')) AS gangguan_sla,
                (SELECT COUNT(*)::int FROM inventory_items WHERE aktif IS TRUE AND minimum_stok > 0 AND stok <= minimum_stok) AS stok_menipis,
                (SELECT COUNT(*)::int FROM warehouse_ont_units WHERE status='STOK_WAREHOUSE') AS ont_gudang,
                (SELECT COUNT(*)::int FROM warehouse_ont_units WHERE status='DIBAWA_TEKNISI') AS ont_teknisi,
                (SELECT COUNT(*)::int FROM warehouse_ont_units WHERE status='TERPAKAI_PELANGGAN') AS ont_terpakai`, params),
            pool.query(`SELECT status_pelanggan AS label, COUNT(*)::int AS total FROM pelanggan GROUP BY status_pelanggan ORDER BY total DESC`),
            pool.query(`SELECT status AS label, COUNT(*)::int AS total FROM prospects GROUP BY status ORDER BY total DESC`),
            pool.query(`SELECT status AS label, COUNT(*)::int AS total FROM installation_orders GROUP BY status ORDER BY total DESC`),
            pool.query(`SELECT u.username,u.nama,u.no_hp,u.area,
                    (SELECT COUNT(*)::int FROM installation_orders io WHERE io.assigned_to=u.username AND io.created_at >= $1 AND io.created_at < $2) AS order_total,
                    (SELECT COUNT(*)::int FROM installation_orders io WHERE io.assigned_to=u.username AND io.status='SELESAI' AND COALESCE(io.selesai_at,io.updated_at) >= $1 AND COALESCE(io.selesai_at,io.updated_at) < $2) AS order_selesai,
                    (SELECT COUNT(*)::int FROM installation_orders io WHERE io.assigned_to=u.username AND io.status='ESKALASI') AS order_kendala,
                    (SELECT COUNT(*)::int FROM pengaduan p WHERE p.assigned_to=u.username AND p.tanggal >= $1 AND p.tanggal < $2) AS tiket_total,
                    (SELECT COUNT(*)::int FROM pengaduan p WHERE p.assigned_to=u.username AND p.status NOT IN ('Selesai','Dibatalkan')) AS tiket_aktif,
                    (SELECT COUNT(*)::int FROM warehouse_ont_units wu WHERE wu.teknisi_username=u.username AND wu.status='DIBAWA_TEKNISI') AS ont_dibawa,
                    (SELECT COALESCE(SUM(im.jumlah),0)::numeric FROM inventory_movements im WHERE im.teknisi_username=u.username AND im.tipe='keluar' AND im.created_at >= $1 AND im.created_at < $2) AS material_keluar
                FROM users u WHERE u.role='teknisi' AND u.aktif IS TRUE
                ORDER BY order_total DESC, tiket_aktif DESC, u.nama NULLS LAST LIMIT 8`, params),
            pool.query(`SELECT nama_barang,kategori,satuan,stok,minimum_stok FROM inventory_items WHERE aktif IS TRUE AND minimum_stok > 0 AND stok <= minimum_stok ORDER BY (stok / NULLIF(minimum_stok,0)) ASC NULLS LAST, nama_barang LIMIT 8`),
            pool.query(`SELECT
                    COUNT(*)::int AS total_item,
                    COALESCE(SUM(stok),0)::numeric AS total_stok,
                    COUNT(*) FILTER (WHERE kategori ILIKE '%ONT%')::int AS item_ont,
                    COUNT(*) FILTER (WHERE kategori ILIKE '%Dropcore%' OR kategori ILIKE '%Precon%' OR nama_barang ILIKE '%drop%' OR nama_barang ILIKE '%precon%')::int AS item_kabel,
                    COUNT(*) FILTER (WHERE aktif IS TRUE AND minimum_stok > 0 AND stok <= minimum_stok)::int AS low_stock
                FROM inventory_items WHERE aktif IS TRUE`),
            pool.query(`SELECT status AS label, COUNT(*)::int AS total FROM pengaduan GROUP BY status ORDER BY total DESC`),
            pool.query(`SELECT COALESCE(NULLIF(kategori,''),'Lainnya') AS label, COUNT(*)::int AS total FROM pengaduan WHERE tanggal >= $1 AND tanggal < $2 GROUP BY COALESCE(NULLIF(kategori,''),'Lainnya') ORDER BY total DESC LIMIT 8`, params),
            pool.query(`WITH months AS (SELECT generate_series(date_trunc('month', NOW()) - interval '5 months', date_trunc('month', NOW()), interval '1 month') AS bulan)
                SELECT TO_CHAR(m.bulan,'Mon') AS label,
                    (SELECT COUNT(*)::int FROM prospects p WHERE date_trunc('month',p.created_at)=m.bulan) AS prospect,
                    (SELECT COUNT(*)::int FROM pelanggan pl WHERE date_trunc('month',pl.tanggal_daftar)=m.bulan AND pl.status_pelanggan='aktif') AS pelanggan
                FROM months m ORDER BY m.bulan`),
            pool.query(`WITH days AS (SELECT generate_series(CURRENT_DATE - interval '6 days', CURRENT_DATE, interval '1 day') AS hari)
                SELECT TO_CHAR(d.hari,'DD Mon') AS label,
                    (SELECT COUNT(*)::int FROM installation_orders io WHERE io.created_at::date=d.hari::date) AS order_baru,
                    (SELECT COUNT(*)::int FROM installation_orders io WHERE io.status='SELESAI' AND COALESCE(io.selesai_at,io.updated_at)::date=d.hari::date) AS selesai,
                    (SELECT COUNT(*)::int FROM pengaduan p WHERE p.tanggal::date=d.hari::date) AS gangguan
                FROM days d ORDER BY d.hari`),
            pool.query(`SELECT tipe,title,subtitle,urgency,url FROM (
                    SELECT 'gangguan' AS tipe, COALESCE(kode_tiket,'Tiket #'||id) AS title, LEFT(keluhan,80) AS subtitle,
                        CASE WHEN prioritas='Critical' OR sla_deadline<NOW() THEN 'high' ELSE 'medium' END AS urgency,
                        '/admin/tiket/'||id AS url, tanggal AS created_at
                    FROM pengaduan WHERE status NOT IN ('Selesai','Dibatalkan')
                    UNION ALL
                    SELECT 'order' AS tipe, kode_order AS title, 'Order pemasangan menunggu tindak lanjut' AS subtitle,
                        CASE WHEN status='ESKALASI' THEN 'high' WHEN status='MENUNGGU_AKTIVASI' THEN 'medium' ELSE 'low' END AS urgency,
                        '/admin/pemasangan/'||id AS url, updated_at AS created_at
                    FROM installation_orders WHERE status IN ('ESKALASI','MENUNGGU_AKTIVASI','OPEN','DIKIRIM','JALAN','ON_SITE','PROSES')
                    UNION ALL
                    SELECT 'stok' AS tipe, nama_barang AS title, 'Stok '||stok||' '||COALESCE(satuan,'')||' • minimum '||minimum_stok AS subtitle,
                        'medium' AS urgency, '/admin/warehouse' AS url, updated_at AS created_at
                    FROM inventory_items WHERE aktif IS TRUE AND minimum_stok > 0 AND stok <= minimum_stok
                ) x ORDER BY CASE urgency WHEN 'high' THEN 1 WHEN 'medium' THEN 2 ELSE 3 END, created_at DESC LIMIT 8`)
        ]);

        res.render('laporan', {
            period,
            rangeLabel: range.label,
            from: req.query.from || '',
            to: req.query.to || '',
            main: mainRes.rows[0] || {},
            customerStatus: customerStatusRes.rows,
            prospectStatus: prospectStatusRes.rows,
            orderStatus: orderStatusRes.rows,
            techPerf: techPerfRes.rows,
            warehouseLow: warehouseLowRes.rows,
            warehouseSummary: warehouseSummaryRes.rows[0] || {},
            gangguanStatus: gangguanStatusRes.rows,
            gangguanKategori: gangguanKategoriRes.rows,
            trendData: JSON.stringify(trendRes.rows),
            orderTrendData: JSON.stringify(orderTrendRes.rows),
            urgentItems: urgentRes.rows,
            adminUser: req.session.adminUser,
            adminNama: req.session.adminNama,
            adminRole: req.session.adminRole,
            formatRupiah,
            csrfToken: req.csrfToken ? req.csrfToken() : '',
            pesan: req.query.pesan || '',
            error: req.query.error || ''
        });
    } catch(e) { console.error(e); res.status(500).send('Gagal memuat laporan.'); }
});

app.get('/admin/laporan/export-pdf', requireProjectManager, async (req, res) => {
    try {
        const statsRes = await pool.query(`SELECT COUNT(*) AS total, COUNT(*) FILTER (WHERE status='Pending') AS pending, COUNT(*) FILTER (WHERE status='Proses') AS proses, COUNT(*) FILTER (WHERE status='Selesai') AS selesai, COUNT(*) FILTER (WHERE sla_deadline<NOW() AND status!='Selesai') AS overdue FROM pengaduan WHERE tanggal>=NOW()-INTERVAL '30 days'`);
        const s = statsRes.rows[0];
        const doc = new PDFDocument({ margin: 50 });
        res.setHeader('Content-Type', 'application/pdf');
        res.setHeader('Content-Disposition', `attachment; filename=starlite-laporan-${Date.now()}.pdf`);
        doc.pipe(res);
        doc.fontSize(22).font('Helvetica-Bold').text('STARLITE HELPDESK', { align:'center' });
        doc.fontSize(12).font('Helvetica').text(`Laporan Bulanan — ${new Date().toLocaleDateString('id-ID',{month:'long',year:'numeric'})}`, { align:'center' });
        doc.moveDown();
        doc.moveTo(50,doc.y).lineTo(545,doc.y).stroke('#2354e6');
        doc.moveDown();
        doc.fontSize(14).font('Helvetica-Bold').text('Ringkasan 30 Hari Terakhir');
        doc.moveDown(0.5);
        [['Total Tiket Masuk',s.total],['Status Pending',s.pending],['Sedang Diproses',s.proses],['Selesai',s.selesai],['SLA Overdue',s.overdue]].forEach(([label,val]) => {
            doc.fontSize(11).font('Helvetica').text(`${label}:`, 60, doc.y, { continued: true, width:250 });
            doc.font('Helvetica-Bold').text(String(val));
        });
        doc.moveDown();
        doc.moveTo(50,doc.y).lineTo(545,doc.y).stroke('#e8ecf4');
        doc.moveDown();
        doc.fontSize(10).font('Helvetica').fillColor('#94a3b8').text(`Digenerate: ${new Date().toLocaleString('id-ID')} oleh Starlite System`, { align:'center' });
        doc.end();
    } catch(e) { console.error(e); res.status(500).send('Gagal export PDF.'); }
});


app.get('/admin/laporan/export-excel', requireProjectManager, async (req, res) => {
    try {
        const rows = await pool.query(`SELECT p.id, p.kode_tiket, p.id_vryx, pl.nama, pl.no_hp, pl.paket_layanan, p.kategori, p.keluhan, p.status, p.prioritas, p.assigned_to, p.sla_deadline, p.tanggal, p.resolved_at,
            CASE WHEN p.sla_deadline<NOW() AND p.status!='Selesai' THEN 'OVERDUE' ELSE 'OK' END AS sla_status
            FROM pengaduan p JOIN pelanggan pl ON p.id_vryx=pl.id_vryx
            ORDER BY p.tanggal DESC`);
        const summary = await pool.query(`SELECT COUNT(*) AS total,
            COUNT(*) FILTER (WHERE status='Pending') AS pending,
            COUNT(*) FILTER (WHERE status='Selesai') AS selesai,
            COUNT(*) FILTER (WHERE sla_deadline<NOW() AND status!='Selesai') AS overdue
            FROM pengaduan`);
        const esc = v => String(v ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
        const s = summary.rows[0];
        const html = `<!doctype html><html><head><meta charset="utf-8"></head><body>
            <h2>Starlite - Laporan Tiket</h2>
            <table border="1"><tr><th>Total</th><th>Pending</th><th>Selesai</th><th>Overdue SLA</th></tr>
            <tr><td>${esc(s.total)}</td><td>${esc(s.pending)}</td><td>${esc(s.selesai)}</td><td>${esc(s.overdue)}</td></tr></table>
            <br>
            <table border="1"><thead><tr><th>ID</th><th>Kode Tiket</th><th>ID Pelanggan</th><th>Nama</th><th>No HP</th><th>Paket</th><th>Kategori</th><th>Keluhan</th><th>Status</th><th>Prioritas</th><th>Teknisi</th><th>SLA Deadline</th><th>SLA</th><th>Tanggal</th><th>Selesai</th></tr></thead><tbody>
            ${rows.rows.map(r => `<tr><td>${esc(r.id)}</td><td>${esc(r.kode_tiket)}</td><td>${esc(r.id_vryx)}</td><td>${esc(r.nama)}</td><td>${esc(r.no_hp)}</td><td>${esc(r.paket_layanan)}</td><td>${esc(r.kategori)}</td><td>${esc(r.keluhan)}</td><td>${esc(r.status)}</td><td>${esc(r.prioritas)}</td><td>${esc(r.assigned_to)}</td><td>${esc(formatTgl(r.sla_deadline))}</td><td>${esc(r.sla_status)}</td><td>${esc(formatTgl(r.tanggal))}</td><td>${esc(formatTgl(r.resolved_at))}</td></tr>`).join('')}
            </tbody></table></body></html>`;
        await logActivity(req, 'export_excel_report', 'laporan', 'tiket', 'Export laporan tiket Excel');
        res.setHeader('Content-Type','application/vnd.ms-excel; charset=utf-8');
        res.setHeader('Content-Disposition', `attachment; filename=starlite-laporan-tiket-${Date.now()}.xls`);
        res.send(html);
    } catch(e) { console.error(e); res.status(500).send('Gagal export Excel.'); }
});


app.get('/admin/laporan/pemasangan/export-excel', requireProjectManager, async (req, res) => {
    try {
        const [summary, orders, teknisiPerf, salesPerf] = await Promise.all([
            pool.query(`SELECT
                (SELECT COUNT(*) FROM prospects) AS calon_masuk,
                (SELECT COUNT(*) FROM installation_orders) AS order_pemasangan,
                (SELECT COUNT(*) FROM installation_orders WHERE status='SELESAI') AS pemasangan_selesai,
                (SELECT COUNT(*) FROM installation_orders WHERE status IN ('OPEN','DIKIRIM','DITERIMA','JALAN','ON_SITE','PROSES','MENUNGGU_AKTIVASI')) AS pemasangan_pending,
                (SELECT COUNT(*) FROM prospects WHERE status='GAGAL_PASANG') AS gagal_pasang,
                (SELECT COUNT(*) FROM pelanggan WHERE DATE_TRUNC('month',tanggal_daftar)=DATE_TRUNC('month',NOW())) AS aktif_bulan_ini,
                (SELECT COUNT(*) FROM pelanggan WHERE status_pelanggan='aktif' AND (id_pelanggan_starlite IS NULL OR id_pelanggan_starlite='')) AS aktif_tanpa_id_resmi`),
            pool.query(`SELECT io.kode_order,io.status,io.assigned_to,u.nama AS teknisi_nama,io.jadwal_pemasangan,io.selesai_at,io.fat_odp_name,io.port,io.jarak_meter,io.panjang_kabel_meter,io.sn_ont,io.redaman,p.kode_prospect,p.id_pelanggan_starlite,p.nama,p.no_hp,p.area,p.created_by AS sales,p.created_at AS prospect_created_at,p.activated_at
                FROM installation_orders io JOIN prospects p ON p.id=io.prospect_id LEFT JOIN users u ON u.username=io.assigned_to ORDER BY io.created_at DESC`),
            pool.query(`SELECT io.assigned_to,u.nama AS teknisi_nama,COUNT(*) AS total_order,COUNT(*) FILTER (WHERE io.status='SELESAI') AS selesai,COUNT(*) FILTER (WHERE io.status IN ('OPEN','DIKIRIM','DITERIMA','JALAN','ON_SITE','PROSES','MENUNGGU_AKTIVASI')) AS pending,COUNT(*) FILTER (WHERE io.status='BATAL') AS batal
                FROM installation_orders io LEFT JOIN users u ON u.username=io.assigned_to GROUP BY io.assigned_to,u.nama ORDER BY total_order DESC`),
            pool.query(`SELECT p.created_by AS sales,COUNT(*) AS calon_masuk,COUNT(*) FILTER (WHERE p.status='AKTIF') AS aktif,COUNT(*) FILTER (WHERE p.status='GAGAL_PASANG') AS gagal_pasang
                FROM prospects p GROUP BY p.created_by ORDER BY calon_masuk DESC`)
        ]);
        const esc = v => String(v ?? '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
        const s = summary.rows[0];
        const summaryRows = Object.entries({
            'Calon pelanggan masuk': s.calon_masuk,
            'Order pemasangan': s.order_pemasangan,
            'Pemasangan selesai': s.pemasangan_selesai,
            'Pemasangan pending': s.pemasangan_pending,
            'Gagal pasang': s.gagal_pasang,
            'Aktif bulan ini': s.aktif_bulan_ini,
            'Pelanggan aktif tanpa ID resmi': s.aktif_tanpa_id_resmi,
        }).map(([k,v]) => `<tr><td>${esc(k)}</td><td>${esc(v)}</td></tr>`).join('');
        const orderRows = orders.rows.map(o => `<tr><td>${esc(o.kode_order)}</td><td>${esc(o.kode_prospect)}</td><td>${esc(o.id_pelanggan_starlite || '')}</td><td>${esc(o.nama)}</td><td>${esc(o.no_hp)}</td><td>${esc(o.area)}</td><td>${esc(o.status)}</td><td>${esc(o.teknisi_nama || o.assigned_to || '')}</td><td>${esc(o.sales || '')}</td><td>${esc(o.fat_odp_name || '')}</td><td>${esc(o.port || '')}</td><td>${esc(o.jarak_meter || '')}</td><td>${esc(o.panjang_kabel_meter || '')}</td><td>${esc(o.sn_ont || '')}</td><td>${esc(o.redaman || '')}</td><td>${esc(formatTgl(o.prospect_created_at))}</td><td>${esc(formatTgl(o.jadwal_pemasangan))}</td><td>${esc(formatTgl(o.selesai_at))}</td><td>${esc(formatTgl(o.activated_at))}</td></tr>`).join('');
        const techRows = teknisiPerf.rows.map(t => `<tr><td>${esc(t.teknisi_nama || t.assigned_to || '-')}</td><td>${esc(t.total_order)}</td><td>${esc(t.selesai)}</td><td>${esc(t.pending)}</td><td>${esc(t.batal)}</td></tr>`).join('');
        const salesRows = salesPerf.rows.map(t => `<tr><td>${esc(t.sales || '-')}</td><td>${esc(t.calon_masuk)}</td><td>${esc(t.aktif)}</td><td>${esc(t.gagal_pasang)}</td></tr>`).join('');
        const html = `<!doctype html><html><head><meta charset="utf-8"></head><body>
            <h2>Starlite - Laporan Pemasangan</h2>
            <table border="1"><tbody>${summaryRows}</tbody></table><br>
            <h3>Detail Order Pemasangan</h3><table border="1"><thead><tr><th>WO</th><th>ID Internal</th><th>ID Resmi Starlite</th><th>Nama</th><th>HP</th><th>Area</th><th>Status</th><th>Teknisi</th><th>Sales</th><th>FAT/ODP</th><th>Port</th><th>Jarak</th><th>Panjang Kabel</th><th>SN ONT</th><th>Redaman</th><th>Calon Masuk</th><th>Jadwal</th><th>Selesai</th><th>Aktivasi</th></tr></thead><tbody>${orderRows}</tbody></table><br>
            <h3>Performa Teknisi</h3><table border="1"><thead><tr><th>Teknisi</th><th>Total Order</th><th>Selesai</th><th>Pending</th><th>Batal</th></tr></thead><tbody>${techRows}</tbody></table><br>
            <h3>Performa Sales</h3><table border="1"><thead><tr><th>Sales</th><th>Calon Masuk</th><th>Aktif</th><th>Gagal Pasang</th></tr></thead><tbody>${salesRows}</tbody></table>
            </body></html>`;
        await logActivity(req, 'export_installation_report', 'laporan', 'pemasangan', 'Export laporan pemasangan Excel');
        res.setHeader('Content-Type','application/vnd.ms-excel; charset=utf-8');
        res.setHeader('Content-Disposition', `attachment; filename=starlite-laporan-pemasangan-${Date.now()}.xls`);
        res.send(html);
    } catch(e) { console.error(e); res.status(500).send('Gagal export laporan pemasangan.'); }
});

app.post('/admin/laporan/email-digest', requireProjectManager, async (req, res) => {
    const { email } = req.body;
    if (!email) return res.redirect('/admin/laporan');
    try {
        const stats = await pool.query(`SELECT COUNT(*) AS total, COUNT(*) FILTER (WHERE status='Pending') AS pending, COUNT(*) FILTER (WHERE status='Selesai') AS selesai, COUNT(*) FILTER (WHERE sla_deadline<NOW() AND status!='Selesai') AS overdue FROM pengaduan WHERE tanggal>=NOW()-INTERVAL '7 days'`);
        const s = stats.rows[0];
        const html = `<div style="font-family:sans-serif;max-width:500px;margin:0 auto;"><h2 style="color:#2354e6;">📊 Starlite Weekly Digest</h2><p>Ringkasan tiket 7 hari terakhir:</p><table style="width:100%;border-collapse:collapse;"><tr><td style="padding:8px;border:1px solid #e8ecf4;">Total Tiket</td><td style="padding:8px;border:1px solid #e8ecf4;font-weight:bold;">${s.total}</td></tr><tr><td style="padding:8px;border:1px solid #e8ecf4;">Pending</td><td style="padding:8px;border:1px solid #e8ecf4;">${s.pending}</td></tr><tr><td style="padding:8px;border:1px solid #e8ecf4;">Selesai</td><td style="padding:8px;border:1px solid #e8ecf4;color:#10b981;">${s.selesai}</td></tr><tr><td style="padding:8px;border:1px solid #e8ecf4;">SLA Overdue</td><td style="padding:8px;border:1px solid #e8ecf4;color:#ef4444;">${s.overdue}</td></tr></table><p style="color:#94a3b8;font-size:12px;">Dikirim otomatis oleh Starlite Support System</p></div>`;
        await kirimEmailDigest(email, `Starlite Weekly Digest — ${new Date().toLocaleDateString('id-ID')}`, html);
        res.redirect('/admin/laporan?pesan=Email+digest+berhasil+dikirim');
    } catch(e) { console.error(e); res.redirect('/admin/laporan?error=Gagal+kirim+email'); }
});

// ============================================================
// EXPORT CSV
// ============================================================
app.get('/admin/export/tiket', requireProjectManager, async (req, res) => {
    try {
        const result = await pool.query(`SELECT p.id, p.id_vryx, pl.nama, pl.no_hp, p.keluhan, p.status, p.prioritas, p.assigned_to, p.tanggal FROM pengaduan p JOIN pelanggan pl ON p.id_vryx=pl.id_vryx ORDER BY p.tanggal DESC`);
        const parser = new Parser({ fields:['id','id_vryx','nama','no_hp','keluhan','status','prioritas','assigned_to','tanggal'] });
        res.header('Content-Type','text/csv').attachment(`starlite-tiket-${Date.now()}.csv`).send(parser.parse(result.rows));
    } catch(e) { res.status(500).send('Gagal export.'); }
});

app.get('/admin/export/pelanggan', requireProjectManager, async (req, res) => {
    try {
        const result = await pool.query(`SELECT p.id_vryx, p.id_pelanggan_starlite, p.nama, p.no_hp, p.email, p.alamat, p.patokan, p.maps_url, p.paket_layanan, p.harga_bulanan, p.status_pelanggan, p.tanggal_daftar, COUNT(pg.id) AS total_tiket
            FROM pelanggan p LEFT JOIN pengaduan pg ON p.id_vryx=pg.id_vryx
            GROUP BY p.id_vryx, p.id_pelanggan_starlite, p.nama, p.no_hp, p.email, p.alamat, p.patokan, p.maps_url, p.paket_layanan, p.harga_bulanan, p.status_pelanggan, p.tanggal_daftar
            ORDER BY p.tanggal_daftar DESC`);
        const parser = new Parser({ fields:['id_vryx','id_pelanggan_starlite','nama','no_hp','email','alamat','patokan','maps_url','paket_layanan','harga_bulanan','status_pelanggan','tanggal_daftar','total_tiket'] });
        res.header('Content-Type','text/csv').attachment(`starlite-pelanggan-${Date.now()}.csv`).send(parser.parse(result.rows));
    } catch(e) { res.status(500).send('Gagal export.'); }
});


// ============================================================
// ACTIVITY LOG & TEMPLATE NOTIFIKASI
// ============================================================

app.get('/admin/notifikasi', requireAdmin, async (req, res) => {
    try {
        const result = await pool.query(`SELECT * FROM dashboard_notifications WHERE target_user=$1 OR target_user IS NULL ORDER BY created_at DESC LIMIT 200`, [req.session.adminUser]);
        res.render('notifikasi', {
            notifications: result.rows.map(n => ({ ...n, created_at_fmt: formatTgl(n.created_at) })),
            adminUser:req.session.adminUser, adminNama:req.session.adminNama, adminRole:req.session.adminRole,
            csrfToken:req.csrfToken(), pesan:req.query.pesan||null, error:req.query.error||null
        });
    } catch(e) { console.error(e); res.status(500).send('Gagal memuat notifikasi dashboard.'); }
});

app.post('/admin/notifikasi/baca-semua', requireAdmin, async (req, res) => {
    try {
        await pool.query(`UPDATE dashboard_notifications SET is_read=TRUE WHERE target_user=$1 OR target_user IS NULL`, [req.session.adminUser]);
        res.redirect('/admin/notifikasi?pesan=Semua+notifikasi+dibaca');
    } catch(e) { res.redirect('/admin/notifikasi?error=Gagal+update+notifikasi'); }
});

app.get('/admin/activity', requireAdminManager, async (req, res) => {
    try {
        const result = await pool.query(`SELECT * FROM activity_log ORDER BY created_at DESC LIMIT 200`);
        res.render('activity', {
            activities: result.rows.map(a => ({ ...a, created_at: formatTgl(a.created_at) })),
            adminUser:req.session.adminUser, adminNama:req.session.adminNama, adminRole:req.session.adminRole,
            csrfToken:req.csrfToken()
        });
    } catch(e) { console.error(e); res.status(500).send('Gagal memuat activity log.'); }
});

app.get('/admin/notifikasi-template', requireAdminManager, async (req, res) => {
    try {
        const result = await pool.query(`SELECT * FROM notifikasi_template ORDER BY tipe, channel`);
        res.render('notif-templates', {
            templates: result.rows,
            adminUser:req.session.adminUser, adminNama:req.session.adminNama, adminRole:req.session.adminRole,
            csrfToken:req.csrfToken(), pesan:req.query.pesan||null, error:req.query.error||null
        });
    } catch(e) { console.error(e); res.status(500).send('Gagal memuat template notifikasi.'); }
});

app.post('/admin/notifikasi-template/simpan', requireAdminManager, async (req, res) => {
    const { tipe, channel, judul, isi, aktif } = req.body;
    if (!tipe || !channel || !isi || !['whatsapp','email','telegram'].includes(channel)) return res.redirect('/admin/notifikasi-template?error=Data+template+tidak+valid');
    try {
        await pool.query(`INSERT INTO notifikasi_template (tipe,channel,judul,isi,aktif,created_by,updated_at)
            VALUES ($1,$2,$3,$4,$5,$6,NOW())
            ON CONFLICT (tipe, channel) DO UPDATE SET judul=EXCLUDED.judul, isi=EXCLUDED.isi, aktif=EXCLUDED.aktif, updated_at=NOW()`,
            [sanitize(tipe), channel, sanitize(judul), sanitize(isi), aktif === 'on', req.session.adminUser]);
        await logActivity(req, 'save_notification_template', 'notifikasi_template', `${tipe}:${channel}`, `Template notifikasi ${tipe}/${channel} disimpan`);
        res.redirect('/admin/notifikasi-template?pesan=Template+notifikasi+disimpan');
    } catch(e) { console.error(e); res.redirect('/admin/notifikasi-template?error=Gagal+simpan+template'); }
});

app.post('/admin/notifikasi-template/hapus/:id', requireAdminManager, async (req, res) => {
    try {
        await logActivity(req, 'delete_notification_template', 'notifikasi_template', req.params.id, `Template notifikasi #${req.params.id} dihapus`);
        await pool.query('DELETE FROM notifikasi_template WHERE id=$1', [req.params.id]);
        res.redirect('/admin/notifikasi-template?pesan=Template+dihapus');
    } catch(e) { res.redirect('/admin/notifikasi-template?error=Gagal+hapus+template'); }
});


// ============================================================
// WAREHOUSE & INVENTORY
// ============================================================
async function saveInventoryFiles(files, movementId, uploadedBy) {
    const mapping = [
        ['invoice_file', 'invoice'],
        ['surat_jalan_file', 'surat_jalan'],
        ['bukti_file', 'bukti'],
        ['evidence_file', 'bukti'],
        ['foto_barang_file', 'foto_barang']
    ];
    for (const [field, jenis] of mapping) {
        const list = files?.[field] || [];
        for (const file of list) {
            const up = await uploadToStorage(file, `movement-${movementId}-${jenis}`, `warehouse/${jenis}`);
            await pool.query(`INSERT INTO inventory_attachments (movement_id,jenis,storage_path,file_name,mime_type,uploaded_by)
                VALUES ($1,$2,$3,$4,$5,$6)`, [movementId, jenis, up.path, up.name, up.mime, uploadedBy]);
        }
    }
}


function normalizeOntSn(raw) {
    return sanitize(raw || '')
        .toUpperCase()
        .replace(/\s+/g, '')
        .replace(/[^A-Z0-9._\-]/g, '');
}

function parseOntSnList(raw) {
    const chunks = String(raw || '')
        .replace(/[;,\t]+/g, '\n')
        .split(/\r?\n/)
        .map(normalizeOntSn)
        .filter(Boolean);
    const seen = new Set();
    const serials = [];
    const duplicates = [];
    for (const sn of chunks) {
        if (seen.has(sn)) duplicates.push(sn);
        else { seen.add(sn); serials.push(sn); }
    }
    return { serials, duplicates };
}

function buildOntSku(merk, tipe) {
    const base = `${merk || 'ONT'}-${tipe || 'UNIT'}`
        .toUpperCase()
        .replace(/[^A-Z0-9]+/g, '-')
        .replace(/^-+|-+$/g, '')
        .slice(0, 54) || 'ONT-UNIT';
    return `ONT-${base}`.slice(0, 70);
}

async function findOrCreateOntItem(db, itemId, merk, tipe, supplier, actor) {
    if (itemId) {
        const r = await db.query('SELECT * FROM inventory_items WHERE id=$1 FOR UPDATE', [itemId]);
        if (!r.rows.length) throw new Error('Master barang ONT tidak ditemukan');
        return r.rows[0];
    }
    const kode = buildOntSku(merk, tipe);
    const nama = `ONT ${sanitize(merk || '')} ${sanitize(tipe || '')}`.replace(/\s+/g, ' ').trim() || 'ONT Unit';
    const r = await db.query(`INSERT INTO inventory_items (kode_barang,nama_barang,kategori,satuan,stok,minimum_stok,lokasi,supplier,catatan,created_by)
        VALUES ($1,$2,'ONT','pcs',0,0,'Warehouse',$3,'Auto dibuat dari input batch ONT',$4)
        ON CONFLICT (kode_barang) DO UPDATE SET nama_barang=EXCLUDED.nama_barang, kategori='ONT', satuan='pcs', supplier=COALESCE(NULLIF(EXCLUDED.supplier,''), inventory_items.supplier), aktif=TRUE, updated_at=NOW()
        RETURNING *`, [kode, nama, sanitize(supplier), actor]);
    const locked = await db.query('SELECT * FROM inventory_items WHERE id=$1 FOR UPDATE', [r.rows[0].id]);
    return locked.rows[0];
}

function makeOntBatchCode() {
    const d = new Date();
    const pad = n => String(n).padStart(2, '0');
    return `BATCH-ONT-${d.getFullYear()}${pad(d.getMonth()+1)}${pad(d.getDate())}-${pad(d.getHours())}${pad(d.getMinutes())}${pad(d.getSeconds())}`;
}

app.get('/admin/warehouse', requireWarehouse, async (req, res) => {
    try {
        const q = sanitize(req.query.q || '');
        const tipe = sanitize(req.query.tipe || '');
        const params = [];
        let itemWhere = '1=1';
        if (q) {
            params.push(`%${q.toLowerCase()}%`);
            itemWhere += ` AND (LOWER(nama_barang) LIKE $${params.length} OR LOWER(kode_barang) LIKE $${params.length} OR LOWER(kategori) LIKE $${params.length})`;
        }
        const [summaryRes, itemsRes, lowStockListRes, movementsRes, teknisiRes, tiketRes, pelangganRes, ordersRes, prospectsRes, ontStatsRes, ontBatchesRes, ontUnitsRes] = await Promise.all([
            pool.query(`SELECT COUNT(*)::int AS total_item,
                COALESCE(SUM(stok),0) AS total_stok,
                COUNT(*) FILTER (WHERE stok <= minimum_stok)::int AS low_stock,
                COUNT(*) FILTER (WHERE aktif IS DISTINCT FROM FALSE)::int AS aktif_item
                FROM inventory_items`),
            pool.query(`SELECT * FROM inventory_items WHERE ${itemWhere} ORDER BY stok <= minimum_stok DESC, nama_barang ASC LIMIT 250`, params),
            pool.query(`SELECT * FROM inventory_items WHERE stok <= minimum_stok AND aktif IS DISTINCT FROM FALSE ORDER BY (minimum_stok - stok) DESC, nama_barang ASC LIMIT 30`),
            pool.query(`SELECT m.*, i.kode_barang, i.nama_barang, i.satuan, u.nama AS actor_nama, io.kode_order, pr.kode_prospect, pr.nama AS prospect_nama, pl.nama AS pelanggan_nama
                FROM inventory_movements m
                JOIN inventory_items i ON i.id=m.item_id
                LEFT JOIN users u ON u.username=m.created_by
                LEFT JOIN installation_orders io ON io.id=m.installation_order_id
                LEFT JOIN prospects pr ON pr.id=m.prospect_id
                LEFT JOIN pelanggan pl ON pl.id_vryx=m.id_vryx
                WHERE ($1::text='' OR m.tipe=$1)
                ORDER BY m.created_at DESC LIMIT 120`, [tipe]),
            pool.query(`SELECT username,nama FROM users WHERE role='teknisi' AND aktif IS DISTINCT FROM FALSE ORDER BY nama`),
            pool.query(`SELECT id,kode_tiket,id_vryx,status FROM pengaduan ORDER BY tanggal DESC LIMIT 200`),
            pool.query(`SELECT id_vryx,id_pelanggan_starlite,nama FROM pelanggan ORDER BY tanggal_daftar DESC LIMIT 300`),
            pool.query(`SELECT io.id,io.kode_order,io.assigned_to,io.status,p.kode_prospect,p.nama,p.no_hp,p.id AS prospect_id
                FROM installation_orders io JOIN prospects p ON p.id=io.prospect_id
                ORDER BY io.created_at DESC LIMIT 250`),
            pool.query(`SELECT id,kode_prospect,nama,no_hp,status FROM prospects ORDER BY created_at DESC LIMIT 250`),
            pool.query(`SELECT COUNT(*)::int AS total_ont,
                COUNT(*) FILTER (WHERE status='STOK_WAREHOUSE')::int AS stok_warehouse,
                COUNT(*) FILTER (WHERE status='DIBAWA_TEKNISI')::int AS dibawa_teknisi,
                COUNT(*) FILTER (WHERE status='TERPAKAI_PELANGGAN')::int AS terpakai,
                COUNT(*) FILTER (WHERE status IN ('RUSAK','RETUR','HILANG'))::int AS bermasalah
                FROM warehouse_ont_units`),
            pool.query(`SELECT b.*, i.kode_barang, i.nama_barang, u.nama AS actor_nama
                FROM warehouse_ont_batches b
                LEFT JOIN inventory_items i ON i.id=b.item_id
                LEFT JOIN users u ON u.username=b.created_by
                ORDER BY b.created_at DESC LIMIT 30`),
            pool.query(`SELECT wu.*, b.batch_code, i.kode_barang, i.nama_barang, u.nama AS teknisi_nama, io.kode_order
                FROM warehouse_ont_units wu
                LEFT JOIN warehouse_ont_batches b ON b.id=wu.batch_id
                LEFT JOIN inventory_items i ON i.id=wu.item_id
                LEFT JOIN users u ON u.username=wu.teknisi_username
                LEFT JOIN installation_orders io ON io.id=wu.installation_order_id
                ORDER BY wu.updated_at DESC, wu.created_at DESC LIMIT 160`)
        ]);
        const movementIds = movementsRes.rows.map(m => m.id);
        let attachments = [];
        if (movementIds.length) {
            const attRes = await pool.query(`SELECT * FROM inventory_attachments WHERE movement_id=ANY($1::int[]) ORDER BY created_at DESC`, [movementIds]);
            attachments = attRes.rows;
        }
        const attMap = {};
        attachments.forEach(a => { (attMap[a.movement_id] ||= []).push(a); });
        res.render('warehouse', {
            summary: summaryRes.rows[0],
            items: itemsRes.rows,
            lowStockList: lowStockListRes.rows,
            movements: movementsRes.rows.map(m => ({ ...m, created_at_fmt: formatTgl(m.created_at), attachments: attMap[m.id] || [] })),
            teknisi: teknisiRes.rows,
            tikets: tiketRes.rows,
            pelanggan: pelangganRes.rows,
            orders: ordersRes.rows,
            prospects: prospectsRes.rows,
            ontStats: ontStatsRes.rows[0] || {},
            ontBatches: ontBatchesRes.rows.map(b => ({ ...b, created_at_fmt: formatTgl(b.created_at) })),
            ontUnits: ontUnitsRes.rows.map(u => ({ ...u, created_at_fmt: formatTgl(u.created_at), updated_at_fmt: formatTgl(u.updated_at) })),
            filters: { q, tipe },
            pesan:req.query.pesan||null,
            error:req.query.error||null,
            adminUser:req.session.adminUser,
            adminNama:req.session.adminNama,
            adminRole:req.session.adminRole,
            csrfToken:req.csrfToken()
        });
    } catch(e) { console.error(e); res.status(500).send('Gagal memuat warehouse. Pastikan schema v6.3 sudah dijalankan.'); }
});

app.post('/admin/warehouse/item/tambah', requireWarehouse, async (req, res) => {
    const { kode_barang, nama_barang, kategori, satuan, stok_awal, minimum_stok, lokasi, supplier, harga_beli, catatan } = req.body;
    if (!nama_barang) return res.redirect('/admin/warehouse?error=Nama+barang+wajib+diisi');
    const initial = Number(String(stok_awal || '0').replace(',', '.')) || 0;
    const min = Number(String(minimum_stok || '0').replace(',', '.')) || 0;
    const makeCodeBase = (value) => {
        const base = sanitize(value || 'BARANG').toUpperCase().replace(/[^A-Z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 42);
        return base || 'BARANG';
    };
    try {
        let kodeFinal = sanitize(kode_barang).toUpperCase();
        if (!kodeFinal) {
            const prefix = makeCodeBase(kategori || nama_barang);
            for (let i = 0; i < 50; i++) {
                const candidate = i === 0 ? prefix : `${prefix}-${String(i+1).padStart(2,'0')}`;
                const exists = await pool.query('SELECT 1 FROM inventory_items WHERE kode_barang=$1 LIMIT 1', [candidate]);
                if (!exists.rows.length) { kodeFinal = candidate; break; }
            }
            if (!kodeFinal) kodeFinal = `${prefix}-${Date.now().toString(36).toUpperCase()}`;
        }
        const ins = await pool.query(`INSERT INTO inventory_items (kode_barang,nama_barang,kategori,satuan,stok,minimum_stok,lokasi,supplier,harga_beli,catatan,created_by)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING *`,
            [kodeFinal, sanitize(nama_barang), sanitize(kategori), sanitize(satuan || 'pcs'), initial, min, sanitize(lokasi), sanitize(supplier), harga_beli ? Number(String(harga_beli).replace(',', '.')) : null, sanitize(catatan), req.session.adminUser]);
        await logActivity(req, 'warehouse_create_item', 'inventory_item', ins.rows[0].id, `Barang ${ins.rows[0].nama_barang} dibuat`, { kode_barang: ins.rows[0].kode_barang, stok_awal: initial });
        res.redirect('/admin/warehouse?pesan=Barang+berhasil+ditambahkan');
    } catch(e) { console.error(e); res.redirect('/admin/warehouse?error=Gagal+tambah+barang.+Kode+mungkin+sudah+ada'); }
});

app.post('/admin/warehouse/item/:id/update', requireWarehouse, async (req, res) => {
    const { nama_barang, kategori, satuan, minimum_stok, lokasi, supplier, harga_beli, aktif, catatan } = req.body;
    try {
        await pool.query(`UPDATE inventory_items SET nama_barang=$1,kategori=$2,satuan=$3,minimum_stok=$4,lokasi=$5,supplier=$6,harga_beli=$7,aktif=$8,catatan=$9,updated_at=NOW() WHERE id=$10`,
            [sanitize(nama_barang), sanitize(kategori), sanitize(satuan || 'pcs'), Number(minimum_stok || 0), sanitize(lokasi), sanitize(supplier), harga_beli ? Number(String(harga_beli).replace(',', '.')) : null, aktif === 'on', sanitize(catatan), req.params.id]);
        await logActivity(req, 'warehouse_update_item', 'inventory_item', req.params.id, `Barang #${req.params.id} diperbarui`);
        res.redirect('/admin/warehouse?pesan=Barang+diperbarui');
    } catch(e) { console.error(e); res.redirect('/admin/warehouse?error=Gagal+update+barang'); }
});

app.post('/admin/warehouse/masuk', requireWarehouse, upload.fields([{name:'evidence_file',maxCount:1},{name:'invoice_file',maxCount:3},{name:'surat_jalan_file',maxCount:3},{name:'bukti_file',maxCount:5},{name:'foto_barang_file',maxCount:8}]), async (req, res) => {
    const { item_id, jumlah, supplier, no_invoice, no_surat_jalan, referensi, catatan } = req.body;
    const qty = parseStockQty(jumlah);
    if (!item_id || !qty) return res.redirect('/admin/warehouse?error=Barang+dan+jumlah+masuk+wajib+valid');
    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        const itemRes = await client.query('SELECT * FROM inventory_items WHERE id=$1 FOR UPDATE', [item_id]);
        if (!itemRes.rows.length) throw new Error('Barang tidak ditemukan');
        const item = itemRes.rows[0];
        const before = Number(item.stok || 0);
        const after = before + qty;
        await client.query('UPDATE inventory_items SET stok=$1, supplier=COALESCE(NULLIF($2,\'\'), supplier), updated_at=NOW() WHERE id=$3', [after, sanitize(supplier), item_id]);
        const movRes = await client.query(`INSERT INTO inventory_movements (item_id,tipe,jumlah,stok_sebelum,stok_sesudah,supplier,no_invoice,no_surat_jalan,referensi,catatan,created_by)
            VALUES ($1,'masuk',$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING *`, [item_id, qty, before, after, sanitize(supplier), sanitize(no_invoice), sanitize(no_surat_jalan), sanitize(referensi), sanitize(catatan), req.session.adminUser]);
        await client.query('COMMIT');
        await saveInventoryFiles(req.files, movRes.rows[0].id, req.session.adminUser);
        await logActivity(req, 'warehouse_stock_in', 'inventory_movement', movRes.rows[0].id, `Barang masuk ${item.nama_barang}: +${qty}`, { item_id, before, after });
        await notifyWarehouseSuperadmin({ movement: movRes.rows[0], item: { ...item, stok: after }, actor: req.session.adminNama || req.session.adminUser, lowStock: after <= Number(item.minimum_stok || 0) });
        res.redirect('/admin/warehouse?pesan=Barang+masuk+berhasil+dicatat');
    } catch(e) { await client.query('ROLLBACK').catch(()=>{}); console.error(e); res.redirect('/admin/warehouse?error=Gagal+catat+barang+masuk'); }
    finally { client.release(); }
});


app.post('/admin/warehouse/ont/batch', requireWarehouse, upload.fields([{name:'evidence_file',maxCount:1},{name:'surat_jalan_file',maxCount:3},{name:'bukti_file',maxCount:5},{name:'foto_barang_file',maxCount:8}]), async (req, res) => {
    const { item_id, merk, tipe, supplier, jumlah_fisik, no_surat_jalan, referensi, catatan, sn_bulk } = req.body;
    const { serials, duplicates } = parseOntSnList(sn_bulk);
    if (duplicates.length) return res.redirect('/admin/warehouse?error=' + encodeURIComponent(`Ada SN duplikat dalam input: ${duplicates.slice(0,8).join(', ')}`));
    const physicalQty = Number(String(jumlah_fisik || serials.length || '0').replace(',', '.')) || 0;
    if (!physicalQty || physicalQty < 1) return res.redirect('/admin/warehouse?error=Jumlah+ONT+masuk+wajib+diisi');
    if (serials.length > physicalQty) return res.redirect('/admin/warehouse?error=' + encodeURIComponent(`Total SN (${serials.length}) lebih banyak dari jumlah ONT masuk (${physicalQty}).`));
    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        if (serials.length) {
            const existing = await client.query('SELECT sn_ont FROM warehouse_ont_units WHERE sn_ont=ANY($1::text[]) LIMIT 20', [serials]);
            if (existing.rows.length) throw new Error(`SN sudah ada di stok: ${existing.rows.map(r=>r.sn_ont).join(', ')}`);
        }
        const item = await findOrCreateOntItem(client, item_id || null, merk, tipe, supplier, req.session.adminUser);
        const before = Number(item.stok || 0);
        const after = before + physicalQty;
        await client.query('UPDATE inventory_items SET stok=$1, supplier=COALESCE(NULLIF($2,\'\'), supplier), kategori=COALESCE(NULLIF(kategori,\'\'), \'ONT\'), satuan=\'pcs\', updated_at=NOW() WHERE id=$3', [after, sanitize(supplier), item.id]);
        const generatedBatch = makeOntBatchCode();
        const batchCode = sanitize(referensi || generatedBatch).toUpperCase();
        const movRes = await client.query(`INSERT INTO inventory_movements (item_id,tipe,jumlah,stok_sebelum,stok_sesudah,supplier,no_surat_jalan,referensi,catatan,created_by)
            VALUES ($1,'masuk',$2,$3,$4,$5,$6,$7,$8,$9) RETURNING *`, [item.id, physicalQty, before, after, sanitize(supplier), sanitize(no_surat_jalan), batchCode, sanitize(catatan), req.session.adminUser]);
        const batchRes = await client.query(`INSERT INTO warehouse_ont_batches (batch_code,item_id,merk,tipe,supplier,jumlah_fisik,jumlah_sn,no_surat_jalan,referensi,catatan,movement_id,created_by)
            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING *`, [batchCode, item.id, sanitize(merk), sanitize(tipe), sanitize(supplier), physicalQty, serials.length, sanitize(no_surat_jalan), sanitize(referensi), sanitize(catatan), movRes.rows[0].id, req.session.adminUser]);
        for (const sn of serials) {
            await client.query(`INSERT INTO warehouse_ont_units (batch_id,item_id,sn_ont,merk,tipe,status,movement_in_id,created_by)
                VALUES ($1,$2,$3,$4,$5,'STOK_WAREHOUSE',$6,$7)`, [batchRes.rows[0].id, item.id, sn, sanitize(merk), sanitize(tipe), movRes.rows[0].id, req.session.adminUser]);
        }
        await client.query('COMMIT');
        await saveInventoryFiles(req.files, movRes.rows[0].id, req.session.adminUser);
        await logActivity(req, 'warehouse_ont_batch_in', 'warehouse_ont_batch', batchRes.rows[0].id, `Batch ONT ${batchCode} masuk: ${physicalQty} unit, ${serials.length} SN awal`, { item_id:item.id, jumlah_fisik:physicalQty, total_sn:serials.length });
        await notifyWarehouseSuperadmin({ movement: movRes.rows[0], item: { ...item, stok: after }, actor: req.session.adminNama || req.session.adminUser, lowStock: false });
        res.redirect('/admin/warehouse?pesan=' + encodeURIComponent(`Batch ONT tersimpan. Jumlah masuk ${physicalQty} unit. SN bisa ditambahkan dari tombol Tambah SN pada batch.`));
    } catch(e) {
        await client.query('ROLLBACK').catch(()=>{});
        console.error(e);
        res.redirect('/admin/warehouse?error=' + encodeURIComponent(e.message || 'Gagal simpan batch ONT'));
    } finally { client.release(); }
});

app.post('/admin/warehouse/ont/batch/:id/sn', requireWarehouse, async (req, res) => {
    const { sn_bulk } = req.body;
    const { serials, duplicates } = parseOntSnList(sn_bulk);
    if (!serials.length) return res.redirect('/admin/warehouse?error=SN+ONT+wajib+diisi');
    if (duplicates.length) return res.redirect('/admin/warehouse?error=' + encodeURIComponent(`Ada SN duplikat dalam input: ${duplicates.slice(0,8).join(', ')}`));
    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        const batchRes = await client.query(`SELECT b.*, i.stok, i.nama_barang, i.kode_barang FROM warehouse_ont_batches b LEFT JOIN inventory_items i ON i.id=b.item_id WHERE b.id=$1 FOR UPDATE`, [req.params.id]);
        if (!batchRes.rows.length) throw new Error('Batch ONT tidak ditemukan');
        const batch = batchRes.rows[0];
        const current = Number(batch.jumlah_sn || 0);
        const physical = Number(batch.jumlah_fisik || 0);
        if (physical && current + serials.length > physical) throw new Error(`Jumlah SN melebihi jumlah batch. Saat ini ${current}/${physical}, input baru ${serials.length}.`);
        const existing = await client.query('SELECT sn_ont FROM warehouse_ont_units WHERE sn_ont=ANY($1::text[]) LIMIT 20', [serials]);
        if (existing.rows.length) throw new Error(`SN sudah ada di stok: ${existing.rows.map(r=>r.sn_ont).join(', ')}`);
        for (const sn of serials) {
            await client.query(`INSERT INTO warehouse_ont_units (batch_id,item_id,sn_ont,merk,tipe,status,movement_in_id,created_by)
                VALUES ($1,$2,$3,$4,$5,'STOK_WAREHOUSE',$6,$7)`, [batch.id, batch.item_id, sn, sanitize(batch.merk), sanitize(batch.tipe), batch.movement_id || null, req.session.adminUser]);
        }
        await client.query(`UPDATE warehouse_ont_batches SET jumlah_sn=jumlah_sn+$1 WHERE id=$2`, [serials.length, batch.id]);
        await client.query('COMMIT');
        await logActivity(req, 'warehouse_ont_batch_add_sn', 'warehouse_ont_batch', batch.id, `Tambah ${serials.length} SN ke batch ${batch.batch_code}`, { sn:serials });
        res.redirect('/admin/warehouse?pesan=' + encodeURIComponent(`${serials.length} SN berhasil ditambahkan ke batch ${batch.batch_code}.`));
    } catch(e) {
        await client.query('ROLLBACK').catch(()=>{});
        console.error(e);
        res.redirect('/admin/warehouse?error=' + encodeURIComponent(e.message || 'Gagal tambah SN ONT'));
    } finally { client.release(); }
});

app.post('/admin/warehouse/serah-teknisi', requireWarehouse, upload.fields([{name:'evidence_file',maxCount:1},{name:'surat_jalan_file',maxCount:3},{name:'bukti_file',maxCount:5},{name:'foto_barang_file',maxCount:8}]), async (req, res) => {
    const { teknisi_username, installation_order_id, material_item_id, jumlah, catatan, sn_bulk } = req.body;
    const { serials, duplicates } = parseOntSnList(sn_bulk);
    const qty = parseStockQty(jumlah);
    if (!teknisi_username) return res.redirect('/admin/warehouse?error=Teknisi+penerima+wajib+dipilih');
    if (duplicates.length) return res.redirect('/admin/warehouse?error=' + encodeURIComponent(`Ada SN duplikat dalam daftar serah: ${duplicates.slice(0,8).join(', ')}`));
    if (!serials.length && (!material_item_id || !qty)) return res.redirect('/admin/warehouse?error=Pilih+minimal+SN+ONT+atau+material+yang+diserahkan');
    const client = await pool.connect();
    const movementIds = [];
    try {
        await client.query('BEGIN');
        const tech = await client.query(`SELECT username,nama FROM users WHERE username=$1 AND role='teknisi' AND aktif IS DISTINCT FROM FALSE`, [sanitize(teknisi_username)]);
        if (!tech.rows.length) throw new Error('Teknisi tidak ditemukan / tidak aktif');
        const techLabel = tech.rows[0].nama || tech.rows[0].username;
        let totalOnt = 0;
        if (serials.length) {
            const units = await client.query(`SELECT wu.*, i.stok, i.nama_barang, i.kode_barang, i.minimum_stok
                FROM warehouse_ont_units wu JOIN inventory_items i ON i.id=wu.item_id
                WHERE wu.sn_ont=ANY($1::text[]) FOR UPDATE`, [serials]);
            const found = new Set(units.rows.map(r => r.sn_ont));
            const missing = serials.filter(sn => !found.has(sn));
            if (missing.length) throw new Error(`SN tidak ditemukan di stok: ${missing.slice(0,8).join(', ')}`);
            const notReady = units.rows.filter(r => r.status !== 'STOK_WAREHOUSE');
            if (notReady.length) throw new Error(`SN tidak berada di warehouse: ${notReady.slice(0,8).map(r=>`${r.sn_ont} (${r.status})`).join(', ')}`);
            for (const u of units.rows) {
                const itemLock = await client.query('SELECT * FROM inventory_items WHERE id=$1 FOR UPDATE', [u.item_id]);
                const item = itemLock.rows[0];
                const before = Number(item.stok || 0);
                if (before < 1) throw new Error(`Stok ${item.nama_barang} tidak cukup`);
                const after = before - 1;
                await client.query('UPDATE inventory_items SET stok=$1, updated_at=NOW() WHERE id=$2', [after, item.id]);
                const mov = await client.query(`INSERT INTO inventory_movements (item_id,tipe,jumlah,stok_sebelum,stok_sesudah,tujuan,teknisi_username,installation_order_id,referensi,catatan,created_by)
                    VALUES ($1,'keluar',1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING *`, [item.id, before, after, `Serah ONT ke teknisi ${techLabel}`, tech.rows[0].username, installation_order_id || null, u.sn_ont, sanitize(catatan || 'Serah ONT ke teknisi'), req.session.adminUser]);
                movementIds.push(mov.rows[0].id);
                await client.query(`UPDATE warehouse_ont_units SET status='DIBAWA_TEKNISI', teknisi_username=$1, movement_out_id=$2, installation_order_id=COALESCE($3, installation_order_id), updated_at=NOW() WHERE id=$4`, [tech.rows[0].username, mov.rows[0].id, installation_order_id || null, u.id]);
                totalOnt++;
            }
        }
        let materialLabel = '';
        if (material_item_id && qty) {
            const itemRes = await client.query('SELECT * FROM inventory_items WHERE id=$1 FOR UPDATE', [material_item_id]);
            if (!itemRes.rows.length) throw new Error('Material tidak ditemukan');
            const item = itemRes.rows[0];
            const before = Number(item.stok || 0);
            if (before < qty) throw new Error(`Stok ${item.nama_barang} tidak cukup`);
            const after = before - qty;
            await client.query('UPDATE inventory_items SET stok=$1, updated_at=NOW() WHERE id=$2', [after, material_item_id]);
            const mov = await client.query(`INSERT INTO inventory_movements (item_id,tipe,jumlah,stok_sebelum,stok_sesudah,tujuan,teknisi_username,installation_order_id,referensi,catatan,created_by)
                VALUES ($1,'keluar',$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING *`, [material_item_id, qty, before, after, `Serah material ke teknisi ${techLabel}`, tech.rows[0].username, installation_order_id || null, sanitize(installation_order_id ? `WO-${installation_order_id}` : ''), sanitize(catatan || 'Serah material ke teknisi'), req.session.adminUser]);
            movementIds.push(mov.rows[0].id);
            materialLabel = `${item.nama_barang} ${qty} ${item.satuan || ''}`.trim();
            await notifyWarehouseSuperadmin({ movement: mov.rows[0], item: { ...item, stok: after }, actor: req.session.adminNama || req.session.adminUser, lowStock: after <= Number(item.minimum_stok || 0) });
        }
        await client.query('COMMIT');
        if (movementIds.length) await saveInventoryFiles(req.files, movementIds[0], req.session.adminUser);
        await logActivity(req, 'warehouse_handover_simple', 'inventory_movement', movementIds[0] || null, `Serah material ke ${techLabel}`, { teknisi: tech.rows[0].username, total_ont: totalOnt, material: materialLabel });
        const parts = [];
        if (totalOnt) parts.push(`${totalOnt} ONT`);
        if (materialLabel) parts.push(materialLabel);
        res.redirect('/admin/warehouse?pesan=' + encodeURIComponent(`${parts.join(' + ')} berhasil diserahkan ke ${techLabel}.`));
    } catch(e) {
        await client.query('ROLLBACK').catch(()=>{});
        console.error(e);
        res.redirect('/admin/warehouse?error=' + encodeURIComponent(e.message || 'Gagal serah material ke teknisi'));
    } finally { client.release(); }
});

app.post('/admin/warehouse/ont/serah', requireWarehouse, upload.fields([{name:'evidence_file',maxCount:1},{name:'surat_jalan_file',maxCount:3},{name:'bukti_file',maxCount:5},{name:'foto_barang_file',maxCount:8}]), async (req, res) => {
    const { teknisi_username, installation_order_id, no_surat_jalan, referensi, catatan, sn_bulk } = req.body;
    const { serials, duplicates } = parseOntSnList(sn_bulk);
    if (!teknisi_username) return res.redirect('/admin/warehouse?error=Teknisi+penerima+wajib+dipilih');
    if (!serials.length) return res.redirect('/admin/warehouse?error=SN+ONT+yang+diserahkan+wajib+diisi');
    if (duplicates.length) return res.redirect('/admin/warehouse?error=' + encodeURIComponent(`Ada SN duplikat dalam daftar serah: ${duplicates.slice(0,8).join(', ')}`));
    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        const tech = await client.query(`SELECT username,nama FROM users WHERE username=$1 AND role='teknisi' AND aktif IS DISTINCT FROM FALSE`, [sanitize(teknisi_username)]);
        if (!tech.rows.length) throw new Error('Teknisi tidak ditemukan / tidak aktif');
        const units = await client.query(`SELECT wu.*, i.stok, i.nama_barang, i.kode_barang, i.minimum_stok
            FROM warehouse_ont_units wu JOIN inventory_items i ON i.id=wu.item_id
            WHERE wu.sn_ont=ANY($1::text[]) FOR UPDATE`, [serials]);
        const found = new Set(units.rows.map(r => r.sn_ont));
        const missing = serials.filter(sn => !found.has(sn));
        if (missing.length) throw new Error(`SN tidak ditemukan di stok: ${missing.slice(0,8).join(', ')}`);
        const notReady = units.rows.filter(r => r.status !== 'STOK_WAREHOUSE');
        if (notReady.length) throw new Error(`SN tidak berada di warehouse: ${notReady.slice(0,8).map(r=>`${r.sn_ont} (${r.status})`).join(', ')}`);
        const moveIds = [];
        for (const u of units.rows) {
            const itemLock = await client.query('SELECT * FROM inventory_items WHERE id=$1 FOR UPDATE', [u.item_id]);
            const item = itemLock.rows[0];
            const before = Number(item.stok || 0);
            if (before < 1) throw new Error(`Stok ${item.nama_barang} tidak cukup`);
            const after = before - 1;
            await client.query('UPDATE inventory_items SET stok=$1, updated_at=NOW() WHERE id=$2', [after, item.id]);
            const mov = await client.query(`INSERT INTO inventory_movements (item_id,tipe,jumlah,stok_sebelum,stok_sesudah,tujuan,teknisi_username,installation_order_id,no_surat_jalan,referensi,catatan,created_by)
                VALUES ($1,'keluar',1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING *`, [item.id, before, after, `Serah ONT ke teknisi ${tech.rows[0].nama || tech.rows[0].username}`, tech.rows[0].username, installation_order_id || null, sanitize(no_surat_jalan), u.sn_ont, sanitize(catatan || referensi || 'Serah ONT ke teknisi'), req.session.adminUser]);
            moveIds.push(mov.rows[0].id);
            await client.query(`UPDATE warehouse_ont_units SET status='DIBAWA_TEKNISI', teknisi_username=$1, movement_out_id=$2, installation_order_id=COALESCE($3, installation_order_id), updated_at=NOW() WHERE id=$4`, [tech.rows[0].username, mov.rows[0].id, installation_order_id || null, u.id]);
        }
        await client.query('COMMIT');
        if (moveIds.length) await saveInventoryFiles(req.files, moveIds[0], req.session.adminUser);
        await logActivity(req, 'warehouse_ont_handover', 'warehouse_ont_units', tech.rows[0].username, `Serah ${serials.length} ONT ke ${tech.rows[0].nama || tech.rows[0].username}`, { sn:serials, no_surat_jalan });
        res.redirect('/admin/warehouse?pesan=' + encodeURIComponent(`${serials.length} ONT berhasil diserahkan ke ${tech.rows[0].nama || tech.rows[0].username}.`));
    } catch(e) {
        await client.query('ROLLBACK').catch(()=>{});
        console.error(e);
        res.redirect('/admin/warehouse?error=' + encodeURIComponent(e.message || 'Gagal serah ONT ke teknisi'));
    } finally { client.release(); }
});

app.post('/admin/warehouse/keluar', requireWarehouse, upload.fields([{name:'evidence_file',maxCount:1},{name:'surat_jalan_file',maxCount:3},{name:'bukti_file',maxCount:5},{name:'foto_barang_file',maxCount:8}]), async (req, res) => {
    let { item_id, jumlah, tujuan, teknisi_username, tiket_id, id_vryx, prospect_id, installation_order_id, no_surat_jalan, referensi, catatan } = req.body;
    const qty = parseStockQty(jumlah);
    if (!item_id || !qty) return res.redirect('/admin/warehouse?error=Barang+dan+jumlah+keluar+wajib+valid');
    const client = await pool.connect();
    try {
        await client.query('BEGIN');
        const itemRes = await client.query('SELECT * FROM inventory_items WHERE id=$1 FOR UPDATE', [item_id]);
        if (!itemRes.rows.length) throw new Error('Barang tidak ditemukan');
        const item = itemRes.rows[0];
        let orderForLog = null;
        if (installation_order_id) {
            const o = await client.query(`SELECT io.*, p.kode_prospect, p.id AS prospect_id, p.nama AS prospect_nama
                FROM installation_orders io JOIN prospects p ON p.id=io.prospect_id WHERE io.id=$1`, [installation_order_id]);
            if (o.rows.length) {
                orderForLog = o.rows[0];
                prospect_id = prospect_id || orderForLog.prospect_id;
                teknisi_username = teknisi_username || orderForLog.assigned_to;
                referensi = referensi || orderForLog.kode_order;
                tujuan = tujuan || `Order pemasangan ${orderForLog.kode_order}`;
            }
        }
        if (prospect_id && !id_vryx) {
            const pr = await client.query(`SELECT p.kode_prospect, pl.id_vryx AS active_id
                FROM prospects p LEFT JOIN pelanggan pl ON pl.id_vryx=p.kode_prospect
                WHERE p.id=$1`, [prospect_id]);
            if (pr.rows.length && pr.rows[0].active_id) id_vryx = pr.rows[0].active_id;
        }
        if (id_vryx) {
            const foundCustomer = await findCustomerByLookup(id_vryx, '', client);
            if (!foundCustomer) throw new Error('Pelanggan aktif tidak ditemukan untuk relasi barang keluar');
            id_vryx = foundCustomer.id_vryx;
        }
        const before = Number(item.stok || 0);
        if (before < qty) throw new Error('Stok tidak cukup');
        const after = before - qty;
        await client.query('UPDATE inventory_items SET stok=$1, updated_at=NOW() WHERE id=$2', [after, item_id]);
        const movRes = await client.query(`INSERT INTO inventory_movements (item_id,tipe,jumlah,stok_sebelum,stok_sesudah,tujuan,teknisi_username,tiket_id,id_vryx,prospect_id,installation_order_id,no_surat_jalan,referensi,catatan,created_by)
            VALUES ($1,'keluar',$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) RETURNING *`, [item_id, qty, before, after, sanitize(tujuan || 'Operasional'), sanitize(teknisi_username), tiket_id || null, sanitize(id_vryx), prospect_id || null, installation_order_id || null, sanitize(no_surat_jalan), sanitize(referensi), sanitize(catatan), req.session.adminUser]);
        if (tiket_id) {
            await client.query('INSERT INTO tiket_log (tiket_id,action,status_lama,status_baru,changed_by,catatan) VALUES ($1,$2,$3,$4,$5,$6)', [tiket_id, 'warehouse_out', null, null, req.session.adminUser, `Barang keluar: ${item.nama_barang} ${qty} ${item.satuan || ''}`]);
        }
        await client.query('COMMIT');
        await saveInventoryFiles(req.files, movRes.rows[0].id, req.session.adminUser);
        await logActivity(req, 'warehouse_stock_out', 'inventory_movement', movRes.rows[0].id, `Barang keluar ${item.nama_barang}: -${qty}`, { item_id, before, after, tiket_id, teknisi_username });
        await notifyWarehouseSuperadmin({ movement: movRes.rows[0], item: { ...item, stok: after }, actor: req.session.adminNama || req.session.adminUser, lowStock: after <= Number(item.minimum_stok || 0) });
        res.redirect('/admin/warehouse?pesan=Barang+keluar+berhasil+dicatat');
    } catch(e) { await client.query('ROLLBACK').catch(()=>{}); console.error(e); res.redirect('/admin/warehouse?error=' + encodeURIComponent(e.message === 'Stok tidak cukup' ? 'Stok tidak cukup' : 'Gagal catat barang keluar')); }
    finally { client.release(); }
});

app.get('/admin/warehouse/file/:id', requireWarehouse, async (req, res) => {
    try {
        const r = await pool.query('SELECT storage_path FROM inventory_attachments WHERE id=$1', [req.params.id]);
        if (!r.rows.length) return res.status(404).send('File tidak ditemukan');
        const url = await getSignedUrl(r.rows[0].storage_path);
        if (!url) return res.status(404).send('Gagal membuat signed URL');
        res.redirect(url);
    } catch(e) { res.status(500).send('Gagal membuka file'); }
});

app.get('/admin/warehouse/export', requireWarehouse, async (req, res) => {
    try {
        const [items, movements] = await Promise.all([
            pool.query(`SELECT kode_barang,nama_barang,kategori,satuan,stok,minimum_stok,lokasi,supplier,harga_beli,aktif,updated_at FROM inventory_items ORDER BY nama_barang`),
            pool.query(`SELECT m.id,m.tipe,i.kode_barang,i.nama_barang,i.satuan,m.jumlah,m.stok_sebelum,m.stok_sesudah,m.tujuan,m.teknisi_username,m.tiket_id,m.id_vryx,m.prospect_id,m.installation_order_id,m.supplier,m.no_invoice,m.no_surat_jalan,m.referensi,m.catatan,m.created_by,m.created_at
                FROM inventory_movements m JOIN inventory_items i ON i.id=m.item_id ORDER BY m.created_at DESC`)
        ]);
        const rowsItems = items.rows.map(i => `<tr><td>${escHtml(i.kode_barang)}</td><td>${escHtml(i.nama_barang)}</td><td>${escHtml(i.kategori)}</td><td>${escHtml(i.satuan)}</td><td>${escHtml(i.stok)}</td><td>${escHtml(i.minimum_stok)}</td><td>${escHtml(i.lokasi)}</td><td>${escHtml(i.supplier)}</td><td>${escHtml(i.harga_beli)}</td><td>${escHtml(i.aktif?'Aktif':'Nonaktif')}</td></tr>`).join('');
        const rowsMov = movements.rows.map(m => `<tr><td>${escHtml(m.id)}</td><td>${escHtml(m.tipe)}</td><td>${escHtml(m.kode_barang)}</td><td>${escHtml(m.nama_barang)}</td><td>${escHtml(m.jumlah)}</td><td>${escHtml(m.satuan)}</td><td>${escHtml(m.stok_sebelum)}</td><td>${escHtml(m.stok_sesudah)}</td><td>${escHtml(m.tujuan)}</td><td>${escHtml(m.teknisi_username)}</td><td>${escHtml(m.tiket_id)}</td><td>${escHtml(m.id_vryx)}</td><td>${escHtml(m.prospect_id)}</td><td>${escHtml(m.installation_order_id)}</td><td>${escHtml(m.supplier)}</td><td>${escHtml(m.no_invoice)}</td><td>${escHtml(m.no_surat_jalan)}</td><td>${escHtml(m.referensi)}</td><td>${escHtml(m.catatan)}</td><td>${escHtml(m.created_by)}</td><td>${escHtml(formatTgl(m.created_at))}</td></tr>`).join('');
        const html = `<!doctype html><html><head><meta charset="utf-8"></head><body><h2>Starlite Warehouse - Stok Barang</h2><table border="1"><thead><tr><th>Kode</th><th>Nama</th><th>Kategori</th><th>Satuan</th><th>Stok</th><th>Min Stok</th><th>Lokasi</th><th>Supplier</th><th>Harga Beli</th><th>Status</th></tr></thead><tbody>${rowsItems}</tbody></table><br><h2>Riwayat Barang Masuk/Keluar</h2><table border="1"><thead><tr><th>ID</th><th>Tipe</th><th>Kode</th><th>Barang</th><th>Jumlah</th><th>Satuan</th><th>Stok Sebelum</th><th>Stok Sesudah</th><th>Tujuan</th><th>Teknisi</th><th>Tiket</th><th>Pelanggan/Internal</th><th>Prospect ID</th><th>WO ID</th><th>Supplier</th><th>Invoice</th><th>Surat Jalan</th><th>Referensi</th><th>Catatan</th><th>Oleh</th><th>Tanggal</th></tr></thead><tbody>${rowsMov}</tbody></table></body></html>`;
        await logActivity(req, 'warehouse_export_excel', 'warehouse', 'export', 'Export data warehouse Excel');
        res.setHeader('Content-Type','application/vnd.ms-excel; charset=utf-8');
        res.setHeader('Content-Disposition', `attachment; filename=starlite-warehouse-${Date.now()}.xls`);
        res.send(html);
    } catch(e) { console.error(e); res.status(500).send('Gagal export warehouse.'); }
});

// ============================================================
// PROFIL & GANTI PASSWORD
// ============================================================
async function renderAdminProfile(req, res, error=null, pesan=null) {
    let userProfile = null;
    let avatarUrl = null;
    try {
        userProfile = await getUserProfileByUsername(req.session.adminUser);
        avatarUrl = await getUserAvatarUrl(userProfile);
    } catch(e) {
        console.error('ADMIN PROFILE LOAD ERROR:', e.message);
    }
    res.render('profil', {
        pesan,
        error,
        adminUser:req.session.adminUser,
        adminNama:req.session.adminNama,
        adminRole:req.session.adminRole,
        userProfile,
        avatarUrl,
        userInitial: userInitial(userProfile || req.session.adminNama || req.session.adminUser),
        csrfToken: req.csrfToken()
    });
}

app.get('/admin/profil', requireAdmin, async (req, res) => {
    return await renderAdminProfile(req, res);
});

app.post('/admin/profil/update', requireAdmin, upload.single('foto_profile'), async (req, res) => {
    const { nama, email, no_hp, area, hapus_foto, avatar_cropped_data } = req.body;
    try {
        const user = await getUserProfileByUsername(req.session.adminUser);
        if (!user) return await renderAdminProfile(req, res, 'Akun .env tidak bisa diubah dari sini.', null);

        let fotoPath = user.foto_profile_path || null;
        let fotoName = user.foto_profile_name || null;
        if (hapus_foto === '1') {
            fotoPath = null;
            fotoName = null;
        }
        const croppedAvatar = avatarDataUrlToUpload(avatar_cropped_data);
        if (croppedAvatar || req.file) {
            const up = await uploadToStorage(croppedAvatar || req.file, `user-${user.id}`, 'avatars');
            fotoPath = up.path;
            fotoName = up.name;
        }
        await pool.query(
            `UPDATE users
             SET nama=$1, email=$2, no_hp=$3, area=$4, foto_profile_path=$5, foto_profile_name=$6
             WHERE username=$7`,
            [sanitize(nama || user.nama || user.username), sanitize(email || ''), sanitize(no_hp || ''), sanitize(area || ''), fotoPath, fotoName, req.session.adminUser]
        );
        req.session.adminNama = sanitize(nama || user.nama || user.username);
        await logActivity(req, 'update_own_profile', 'users', String(user.id), `Admin ${req.session.adminUser} memperbarui profil`, { avatar_updated: !!(avatar_cropped_data || req.file), avatar_removed: hapus_foto === '1' });
        return await renderAdminProfile(req, res, null, 'Profil berhasil diperbarui.');
    } catch(e) {
        console.error('ADMIN PROFILE UPDATE ERROR:', e);
        return await renderAdminProfile(req, res, 'Gagal memperbarui profil.', null);
    }
});

app.post('/admin/profil/ganti-password', requireAdmin, async (req, res) => {
    const { password_lama, password_baru, password_konfirm } = req.body;
    if (password_baru !== password_konfirm) return await renderAdminProfile(req, res, 'Konfirmasi password tidak cocok.', null);
    if (password_baru.length < 8) return await renderAdminProfile(req, res, 'Password minimal 8 karakter.', null);
    try {
        const userRes = await pool.query('SELECT * FROM users WHERE username=$1', [req.session.adminUser]);
        if (!userRes.rows.length) return await renderAdminProfile(req, res, 'Akun .env tidak bisa diubah dari sini.', null);
        const valid = await bcrypt.compare(password_lama, userRes.rows[0].password);
        if (!valid) return await renderAdminProfile(req, res, 'Password lama salah.', null);
        await pool.query('UPDATE users SET password=$1 WHERE id=$2', [await bcrypt.hash(password_baru,12), userRes.rows[0].id]);
        return await renderAdminProfile(req, res, null, 'Password berhasil diubah!');
    } catch(e) {
        console.error('ADMIN PROFILE PASSWORD ERROR:', e);
        return await renderAdminProfile(req, res, 'Terjadi kesalahan sistem.', null);
    }
});

// ============================================================
// ADMIN USERS (superadmin only)
// ============================================================
app.get('/admin/users', requireAdminManager, async (req, res) => {
    try {
        const result = await pool.query('SELECT id,username,nama,role,email,no_hp,telegram_chat_id,area,aktif,registration_status,created_at FROM users ORDER BY created_at DESC');
        res.render('users', {
            users:result.rows,
            adminUser:req.session.adminUser,
            adminNama:req.session.adminNama,
            adminRole:req.session.adminRole,
            pesan:req.query.pesan||null,
            error:req.query.error||null,
            csrfToken: req.csrfToken(),
            section: req.query.section || '',
        });
    } catch(e) { console.error(e); res.status(500).send('Gagal memuat halaman users.'); }
});

app.post('/admin/users/tambah', requireAdminManager, async (req, res) => {
    const { username, password, nama, role, email, no_hp, telegram_chat_id, area } = req.body;
    if (!username || !password || !nama) return res.redirect('/admin/users?error=Semua+field+harus+diisi');
    if (password.length < 8) return res.redirect('/admin/users?error=Password+minimal+8+karakter');
    if (!ROLE_OPTIONS.includes(role)) return res.redirect('/admin/users?error=Role+tidak+valid');
    if (['sales','teknisi','warehouse','administrator'].includes(role)) return res.redirect('/admin/users?error=Sales,+teknisi,+warehouse,+dan+owner/administrator+harus+daftar+lewat+Telegram+lalu+di-ACC+superadmin');
    if (role === 'superadmin' && req.session.adminRole !== 'superadmin') return res.redirect('/admin/users?error=Hanya+superadmin+bisa+membuat+superadmin');
    try {
        const cek = await pool.query('SELECT id FROM users WHERE username=$1', [sanitize(username)]);
        if (cek.rows.length > 0) return res.redirect('/admin/users?error=Username+sudah+digunakan');
        const hash = await bcrypt.hash(password, 12);
        await pool.query('INSERT INTO users (username,password,nama,role,email,no_hp,telegram_chat_id,area) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)', [sanitize(username), hash, sanitize(nama), role, sanitize(email), sanitize(no_hp), sanitize(telegram_chat_id), sanitize(area)]);
        res.redirect('/admin/users?pesan=User+berhasil+ditambahkan');
    } catch(e) { console.error(e); res.redirect('/admin/users?error=Gagal+tambah+user'); }
});


app.post('/admin/users/edit/:id', requireAdminManager, async (req, res) => {
    const { nama, role, email, no_hp, telegram_chat_id, area, password } = req.body;
    if (!nama) return res.redirect('/admin/users?error=Nama+wajib+diisi');
    if (!ROLE_OPTIONS.includes(role)) return res.redirect('/admin/users?error=Role+tidak+valid');
    if (password && password.length < 8) return res.redirect('/admin/users?error=Password+minimal+8+karakter');

    try {
        const currentRes = await pool.query('SELECT * FROM users WHERE id=$1', [req.params.id]);
        if (!currentRes.rows.length) return res.redirect('/admin/users?error=User+tidak+ditemukan');
        const current = currentRes.rows[0];
        const editingSelf = current.username === req.session.adminUser;

        if (current.role === 'superadmin' && req.session.adminRole !== 'superadmin') {
            return res.redirect('/admin/users?error=Hanya+superadmin+bisa+mengubah+superadmin');
        }
        if (role === 'superadmin' && req.session.adminRole !== 'superadmin') {
            return res.redirect('/admin/users?error=Hanya+superadmin+bisa+memberi+role+superadmin');
        }

        const nextRole = editingSelf ? current.role : role;
        // Approval/aktivasi akun Telegram hanya boleh dilakukan superadmin.
        const requestedAktif = (req.body.aktif === 'true' || req.body.aktif === 'on');
        const nextAktif = editingSelf ? true : (req.session.adminRole === 'superadmin' ? requestedAktif : current.aktif);

        if (password) {
            const hash = await bcrypt.hash(password, 12);
            await pool.query(`UPDATE users SET nama=$1,role=$2,email=$3,no_hp=$4,telegram_chat_id=$5,area=$6,aktif=$7,password=$8 WHERE id=$9`,
                [sanitize(nama), nextRole, sanitize(email), sanitize(no_hp), sanitize(telegram_chat_id), sanitize(area), nextAktif, hash, req.params.id]);
        } else {
            await pool.query(`UPDATE users SET nama=$1,role=$2,email=$3,no_hp=$4,telegram_chat_id=$5,area=$6,aktif=$7 WHERE id=$8`,
                [sanitize(nama), nextRole, sanitize(email), sanitize(no_hp), sanitize(telegram_chat_id), sanitize(area), nextAktif, req.params.id]);
        }

        await logActivity(req, 'update_user', 'users', current.username, `User ${current.username} diperbarui`, { role: nextRole, aktif: nextAktif });
        res.redirect('/admin/users?pesan=User+berhasil+diperbarui');
    } catch(e) { console.error(e); res.redirect('/admin/users?error=Gagal+edit+user'); }
});

app.post('/admin/users/approve/:id', requireSuperadmin, async (req, res) => {
    try {
        const r = await pool.query(`UPDATE users SET aktif=TRUE, registration_status='approved' WHERE id=$1 RETURNING *`, [req.params.id]);
        if (!r.rows.length) return res.redirect('/admin/users?error=User+tidak+ditemukan');
        const user = r.rows[0];
        await logActivity(req, 'approve_user_registration', 'users', user.username, `Superadmin approve akun ${user.username}`, { role:user.role, source:'telegram' });
        if (user.telegram_chat_id) await sendTelegramNotify(user.telegram_chat_id, `✅ Pendaftaran ${telegramSafe(APP_NAME)} sudah di-ACC superadmin.

Role: ${telegramSafe(userRoleLabel(user.role))}
Username: ${telegramSafe(user.username)}

Silakan login ke aplikasi. Jika belum punya password, minta reset password ke superadmin.`, 'user_registration_approved');
        res.redirect('/admin/users?pesan=Akun+berhasil+di-ACC');
    } catch(e) { console.error(e); res.redirect('/admin/users?error=Gagal+approve+akun'); }
});

app.post('/admin/users/tolak/:id', requireSuperadmin, async (req, res) => {
    try {
        const r = await pool.query(`UPDATE users SET aktif=FALSE, registration_status='rejected' WHERE id=$1 AND aktif IS FALSE RETURNING *`, [req.params.id]);
        if (!r.rows.length) return res.redirect('/admin/users?error=User+tidak+ditemukan+atau+sudah+aktif');
        const user = r.rows[0];
        await logActivity(req, 'reject_user_registration', 'users', user.username, `Superadmin menolak akun ${user.username}`, { role:user.role, source:'telegram' });
        if (user.telegram_chat_id) await sendTelegramNotify(user.telegram_chat_id, `❌ Pendaftaran ${telegramSafe(APP_NAME)} belum disetujui. Hubungi superadmin.`, 'user_registration_rejected');
        res.redirect('/admin/users?pesan=Pendaftaran+akun+ditolak');
    } catch(e) { console.error(e); res.redirect('/admin/users?error=Gagal+menolak+akun'); }
});

app.post('/admin/users/hapus/:id', requireAdminManager, async (req, res) => {
    try {
        await pool.query('DELETE FROM users WHERE id=$1 AND username!=$2', [req.params.id, req.session.adminUser]);
        res.redirect('/admin/users');
    } catch(e) { res.redirect('/admin/users'); }
});


// ============================================================
// TELEGRAM BOT — Registrasi Teknisi & Update Tiket via grup/pribadi
// ============================================================
let telegramPollingOffset = 0;
async function telegramApi(method, payload={}) {
    if (!process.env.TELEGRAM_BOT_TOKEN) return null;
    const url = `https://api.telegram.org/bot${process.env.TELEGRAM_BOT_TOKEN}/${method}`;
    const res = await axios.post(url, payload);
    return res.data;
}
async function sendTelegramPlain(chatId, text, options={}) {
    return sendTelegramNotify(chatId, telegramSafe(text), options.tipe || 'telegram_bot', {
        disable_web_page_preview: options.disable_web_page_preview ?? true,
        reply_markup: options.reply_markup
    });
}
const telegramRegisterSessions = new Map();
function telegramSessionKey(fromId) {
    return String(fromId || '');
}
function buildRegisterRoleKeyboard() {
    return {
        inline_keyboard: [[
            { text:'ADMIN', callback_data:'regrole:administrator' },
            { text:'TEKNISI', callback_data:'regrole:teknisi' }
        ],[
            { text:'SALES', callback_data:'regrole:sales' },
            { text:'WAREHOUSE', callback_data:'regrole:warehouse' }
        ]]
    };
}
function telegramWelcomeText() {
    return `Selamat datang di Bot ${APP_NAME}.

Daftar akun staff lewat Telegram dibuat step-by-step:
1. Ketik /daftar
2. Isi nama lengkap
3. Pilih role dari tombol ADMIN / TEKNISI / SALES / WAREHOUSE
4. Isi nomor WA opsional
5. Isi Gmail
6. Jawab OKE untuk kirim

Catatan penting:
- /start hanya untuk membuka panduan, bukan nama.
- Satu akun Telegram hanya bisa daftar 1x.
- Semua akun baru menunggu konfirmasi KULTIVATOR / superadmin.

Khusus teknisi aktif:
/tiket untuk cek gangguan
/order untuk cek pemasangan
/status NOMOR_TIKET onsite|jalan|selesai|eskalasi
/wo KODE_ORDER diterima|jalan|onsite|selesai`;
}
function registerRoleFromCallback(raw) {
    return normalizeTelegramRegisterRole(raw === 'administrator' ? 'owner' : raw);
}
function isSkipValue(text) {
    return ['', '-', 'skip', 'kosong', 'lewati', 'tidak ada', 'ga ada', 'nggak ada', 'gak ada'].includes(String(text || '').toLowerCase().trim());
}
function isValidEmailAddress(email) {
    const value = String(email || '').trim();
    return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(value);
}
async function hasTelegramRegistration(fromId) {
    const existing = await pool.query(`SELECT * FROM users WHERE telegram_chat_id=$1 LIMIT 1`, [String(fromId)]);
    return existing.rows[0] || null;
}
async function startTelegramRegistration({ chatId, fromId }) {
    const existing = await hasTelegramRegistration(fromId);
    if (existing) {
        const status = existing.registration_status || (existing.aktif === false ? 'pending' : 'approved');
        if (status === 'approved' && existing.aktif !== false) return sendTelegramPlain(chatId, `Akun Telegram ini sudah terdaftar dan aktif.\n\nRole: ${userRoleLabel(existing.role)}\nUsername: ${existing.username}`);
        if (status === 'rejected') return sendTelegramPlain(chatId, 'Akun Telegram ini sudah pernah daftar dan pendaftarannya ditolak. Satu akun Telegram hanya bisa daftar 1x. Hubungi KULTIVATOR / superadmin jika perlu bantuan.');
        return sendTelegramPlain(chatId, 'Pendaftaran akun Telegram ini sudah masuk dan masih menunggu konfirmasi KULTIVATOR / superadmin.');
    }
    telegramRegisterSessions.set(telegramSessionKey(fromId), { step:'nama', chatId, startedAt:Date.now() });
    await sendTelegramPlain(chatId, `Halo, kita buat akun staff ${APP_NAME}.\n\nKetik nama lengkap kamu dulu.\n\nContoh: Budi Santoso\n\nKetik /batal untuk membatalkan.`);
}
async function submitTelegramRegistration({ chatId, fromId }) {
    const key = telegramSessionKey(fromId);
    const session = telegramRegisterSessions.get(key);
    if (!session || session.step !== 'confirm') return sendTelegramPlain(chatId, 'Belum ada data pendaftaran yang siap dikirim. Ketik /daftar untuk mulai.');

    const existing = await hasTelegramRegistration(fromId);
    if (existing) {
        telegramRegisterSessions.delete(key);
        const status = existing.registration_status || (existing.aktif === false ? 'pending' : 'approved');
        if (status === 'rejected') return sendTelegramPlain(chatId, 'Akun Telegram ini sudah pernah daftar dan pendaftarannya ditolak. Satu akun Telegram hanya bisa daftar 1x.');
        return sendTelegramPlain(chatId, existing.aktif !== false ? 'Akun Telegram ini sudah terdaftar dan aktif.' : 'Pendaftaran akun Telegram ini sudah masuk dan masih menunggu ACC.');
    }

    let username = createRoleUsername(session.nama, fromId, session.roleInfo.role);
    let n = 1;
    while ((await pool.query('SELECT 1 FROM users WHERE username=$1', [username])).rows.length) username = `${createRoleUsername(session.nama, fromId, session.roleInfo.role)}_${n++}`.slice(0, 50);
    const tempPassword = `Stl-${Math.random().toString(36).slice(2,8).toUpperCase()}`;
    const randomPass = await bcrypt.hash(tempPassword, 12);
    const ins = await pool.query(`INSERT INTO users (username,password,nama,role,email,no_hp,telegram_chat_id,area,aktif,registration_status)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,FALSE,'pending') RETURNING *`, [
        username,
        randomPass,
        sanitize(session.nama),
        session.roleInfo.role,
        sanitize(session.email),
        sanitize(session.no_hp || ''),
        String(fromId),
        '-',
    ]);

    telegramRegisterSessions.delete(key);
    await notifySuperadminsUserRegistration(ins.rows[0], session.roleInfo.label);
    await sendTelegramPlain(chatId, `✅ Data pendaftaran terkirim.\n\nNama: ${session.nama}\nRole: ${session.roleInfo.label}\nNo WA: ${session.no_hp || '-'}\nGmail: ${session.email}\n\nUsername: ${username}\nPassword sementara: ${tempPassword}\n\nSimpan username dan password ini.\nTunggu KULTIVATOR konfirmasi :)`);
}
async function processTelegramRegistrationText({ chatId, fromId, text }) {
    const key = telegramSessionKey(fromId);
    const session = telegramRegisterSessions.get(key);
    if (!session) return false;

    const clean = String(text || '').trim();
    if (/^\/batal/i.test(clean)) {
        telegramRegisterSessions.delete(key);
        await sendTelegramPlain(chatId, 'Pendaftaran dibatalkan. Ketik /daftar jika ingin mulai lagi.');
        return true;
    }
    if (/^\/daftar/i.test(clean)) {
        telegramRegisterSessions.delete(key);
        await startTelegramRegistration({ chatId, fromId });
        return true;
    }
    if (/^\/start/i.test(clean)) {
        telegramRegisterSessions.delete(key);
        await sendTelegramPlain(chatId, telegramWelcomeText());
        return true;
    }
    if (/^\//.test(clean)) {
        await sendTelegramPlain(chatId, 'Perintah tidak bisa dipakai sebagai data pendaftaran. Kalau ingin ulang, ketik /daftar. Kalau ingin batal, ketik /batal.');
        return true;
    }

    if (session.step === 'nama') {
        if (clean.length < 3) {
            await sendTelegramPlain(chatId, 'Nama terlalu pendek. Ketik nama lengkap kamu.');
            return true;
        }
        session.nama = clean.slice(0, 80);
        session.step = 'role';
        telegramRegisterSessions.set(key, session);
        await sendTelegramPlain(chatId, `Nama: ${session.nama}\n\nPilih role akun kamu:`, { reply_markup: buildRegisterRoleKeyboard() });
        return true;
    }

    if (session.step === 'role') {
        const roleInfo = normalizeTelegramRegisterRole(clean);
        if (!roleInfo) {
            await sendTelegramPlain(chatId, 'Pilih role dari tombol inline: ADMIN, TEKNISI, SALES, atau WAREHOUSE.', { reply_markup: buildRegisterRoleKeyboard() });
            return true;
        }
        session.roleInfo = roleInfo;
        session.step = 'wa';
        telegramRegisterSessions.set(key, session);
        await sendTelegramPlain(chatId, `Role dipilih: ${roleInfo.label}\n\nMasukkan nomor WA. Boleh dikosongi, kirim tanda - kalau tidak ingin isi.`);
        return true;
    }

    if (session.step === 'wa') {
        session.no_hp = isSkipValue(clean) ? '' : clean.slice(0, 30);
        session.step = 'email';
        telegramRegisterSessions.set(key, session);
        await sendTelegramPlain(chatId, 'Masukkan Gmail / email aktif kamu.\n\nContoh: nama@gmail.com');
        return true;
    }

    if (session.step === 'email') {
        if (!isValidEmailAddress(clean)) {
            await sendTelegramPlain(chatId, 'Format Gmail/email belum benar. Coba ketik ulang.\n\nContoh: nama@gmail.com');
            return true;
        }
        session.email = clean.slice(0, 120).toLowerCase();
        session.step = 'confirm';
        telegramRegisterSessions.set(key, session);
        await sendTelegramPlain(chatId, `Konfirmasi data pendaftaran:\n\nNama: ${session.nama}\nRole: ${session.roleInfo.label}\nNo WA: ${session.no_hp || '-'}\nGmail: ${session.email}\n\nKalau sudah benar, jawab: OKE\nKalau salah, ketik /daftar untuk ulang dari awal atau /batal untuk batal.`);
        return true;
    }

    if (session.step === 'confirm') {
        if (/^(oke|ok|ya|iya|benar|lanjut|gas|gass)$/i.test(clean)) {
            await submitTelegramRegistration({ chatId, fromId });
            return true;
        }
        await sendTelegramPlain(chatId, 'Kalau data sudah benar, jawab OKE. Kalau ingin ulang, ketik /daftar. Kalau batal, ketik /batal.');
        return true;
    }

    return false;
}
async function handleTelegramRegisterRoleCallback(cb) {
    const data = cb.data || '';
    const roleKey = data.split(':')[1] || '';
    const roleInfo = registerRoleFromCallback(roleKey);
    const chatId = cb.message?.chat?.id || cb.from.id;
    const fromId = cb.from.id;
    const key = telegramSessionKey(fromId);
    const session = telegramRegisterSessions.get(key);

    await telegramApi('answerCallbackQuery', { callback_query_id: cb.id, text: roleInfo ? `Role: ${roleInfo.label}` : 'Role tidak valid' });
    if (cb.message?.message_id) {
        try {
            await telegramApi('editMessageReplyMarkup', { chat_id: chatId, message_id: cb.message.message_id, reply_markup:{ inline_keyboard: [] } });
        } catch(_) {}
    }
    if (!session || session.step !== 'role') return sendTelegramPlain(chatId, 'Sesi pendaftaran tidak ditemukan. Ketik /daftar untuk mulai lagi.');
    if (!roleInfo) return sendTelegramPlain(chatId, 'Role tidak valid. Ketik /daftar untuk mulai lagi.');

    session.roleInfo = roleInfo;
    session.step = 'wa';
    telegramRegisterSessions.set(key, session);
    await sendTelegramPlain(chatId, `Role dipilih: ${roleInfo.label}\n\nMasukkan nomor WA. Boleh dikosongi, kirim tanda - kalau tidak ingin isi.`);
}
async function registerUserFromTelegram({ chatId, fromId, text }) {
    return startTelegramRegistration({ chatId, fromId });
}
async function registerTechnicianFromTelegram(args) {
    return registerUserFromTelegram(args);
}
async function findTechnicianByTelegram(fromId, chatId) {
    const r = await pool.query(`SELECT * FROM users WHERE role='teknisi' AND aktif IS TRUE AND (telegram_chat_id=$1 OR telegram_chat_id=$2) LIMIT 1`, [String(fromId), String(chatId)]);
    return r.rows[0] || null;
}
async function listTechnicianTickets(chatId, fromId) {
    const tech = await findTechnicianByTelegram(fromId, chatId);
    if (!tech) return sendTelegramPlain(chatId, 'Akun teknisi belum aktif/terdaftar. Daftar dulu atau tunggu approval admin.');
    const r = await pool.query(`SELECT p.id,p.kode_tiket,p.status,p.prioritas,p.keluhan,pl.nama,pl.id_vryx,pl.alamat,pl.maps_url
        FROM pengaduan p JOIN pelanggan pl ON p.id_vryx=pl.id_vryx
        WHERE p.assigned_to=$1 AND p.status NOT IN ('Selesai','Dibatalkan')
        ORDER BY CASE p.prioritas WHEN 'Critical' THEN 1 WHEN 'High' THEN 2 WHEN 'Medium' THEN 3 ELSE 4 END, p.tanggal DESC LIMIT 10`, [tech.username]);
    if (!r.rows.length) return sendTelegramPlain(chatId, 'Belum ada order aktif untuk Anda.');
    const msg = r.rows.map(t => `#${t.id} / ${t.kode_tiket || '-'}\n${t.nama} (${t.id_vryx})\n${t.status} • ${t.prioritas}\n${String(t.keluhan || '').slice(0,120)}\nMaps: ${t.maps_url || '-'}`).join('\n\n');
    await sendTelegramNotify(chatId, telegramSafe(`🛠️ Order aktif Anda:\n\n${msg}\n\nUpdate: /status NOMOR_TIKET onsite|jalan|selesai|eskalasi`), 'teknisi_list_tiket');
}
async function updateTicketFromTelegram({ chatId, fromId, ticketRef, status, catatan='Update via Telegram' }) {
    const tech = await findTechnicianByTelegram(fromId, chatId);
    if (!tech) return sendTelegramPlain(chatId, 'Akun teknisi belum aktif/terdaftar.');
    const newStatus = statusFromBot(status) || status;
    if (!STATUS_OPTIONS.includes(newStatus)) return sendTelegramPlain(chatId, 'Status tidak valid. Pakai: proses, jalan, onsite, selesai, eskalasi.');
    const tRes = await pool.query(`SELECT p.*,pl.nama,pl.no_hp,pl.email,pl.alamat,pl.maps_url,pl.paket_layanan FROM pengaduan p JOIN pelanggan pl ON p.id_vryx=pl.id_vryx WHERE (p.id::text=$1 OR p.kode_tiket=$1) LIMIT 1`, [String(ticketRef)]);
    if (!tRes.rows.length) return sendTelegramPlain(chatId, 'Tiket tidak ditemukan.');
    const tiket = tRes.rows[0];
    if (tiket.assigned_to !== tech.username) return sendTelegramPlain(chatId, 'Tiket ini bukan assign untuk akun teknisi Anda.');
    const statusLama = tiket.status;
    await pool.query(`UPDATE pengaduan SET status=$1, resolved_at=CASE WHEN $1='Selesai' THEN COALESCE(resolved_at,NOW()) ELSE resolved_at END WHERE id=$2`, [newStatus, tiket.id]);
    await pool.query('INSERT INTO tiket_log (tiket_id,action,status_lama,status_baru,changed_by,catatan) VALUES ($1,$2,$3,$4,$5,$6)', [tiket.id,'telegram_update',statusLama,newStatus,tech.username,sanitize(catatan)]);
    await pool.query(`INSERT INTO activity_log (actor_user,actor_role,action,entity_type,entity_id,description,metadata) VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb)`, [tech.username,'teknisi','telegram_update_ticket','tiket',String(tiket.id),`Teknisi ${tech.nama || tech.username} update tiket #${tiket.id}: ${statusLama} → ${newStatus}`, JSON.stringify({ source:'telegram', chat_id:chatId })]);
    const pl = { id_vryx:tiket.id_vryx, nama:tiket.nama, no_hp:tiket.no_hp, email:tiket.email, alamat:tiket.alamat, maps_url:tiket.maps_url, paket_layanan:tiket.paket_layanan };
    await notifyStatusUpdate(pl, { ...tiket, status:newStatus }, catatan);
    await createDashboardNotification({ tipe:'teknisi_update', title:`🛠️ Teknisi update tiket #${tiket.id}`, message:`${tech.nama || tech.username}: ${statusLama} → ${newStatus}. ${catatan || ''}`, url:`/admin/tiket/${tiket.id}`, targetRole:'admin', metadata:{ tiket_id:tiket.id, teknisi:tech.username, status:newStatus } });
    await sendTelegramPlain(chatId, `✅ Status tiket #${tiket.id} diperbarui: ${statusLama} → ${newStatus}`);
}

async function listTechnicianInstallOrders(chatId, fromId) {
    const tech = await findTechnicianByTelegram(fromId, chatId);
    if (!tech) return sendTelegramPlain(chatId, 'Akun teknisi belum aktif/terdaftar.');
    const r = await pool.query(`SELECT io.id,io.kode_order,io.status,p.kode_prospect,p.nama,p.no_hp,p.alamat,p.maps_url,p.paket_layanan
        FROM installation_orders io JOIN prospects p ON p.id=io.prospect_id
        WHERE io.assigned_to=$1 AND io.status NOT IN ('SELESAI','BATAL')
        ORDER BY io.created_at DESC LIMIT 10`, [tech.username]);
    if (!r.rows.length) return sendTelegramPlain(chatId, 'Belum ada order pemasangan aktif untuk Anda.');
    const msg = r.rows.map(o => `${o.kode_order}
${o.nama} (${o.kode_prospect})
${orderStatusLabel(o.status)} • ${o.paket_layanan || '-'}
HP: ${o.no_hp || '-'}
Maps: ${o.maps_url || '-'}`).join('\n\n');
    await sendTelegramNotify(chatId, telegramSafe(`🧰 Order pemasangan aktif:\n\n${msg}\n\nUpdate: /wo KODE_ORDER diterima|jalan|onsite|selesai`), 'teknisi_list_install');
}
function statusInstallFromBot(raw) {
    const text = String(raw || '').toLowerCase().replace(/[_-]+/g,' ').trim();
    const map = { diterima:'DITERIMA', terima:'DITERIMA', jalan:'JALAN', perjalanan:'JALAN', onsite:'ON_SITE', 'on site':'ON_SITE', lokasi:'ON_SITE', proses:'PROSES', aktivasi:'MENUNGGU_AKTIVASI', selesai:'SELESAI', eskalasi:'ESKALASI', batal:'BATAL' };
    return map[text] || raw;
}
async function updateInstallFromTelegram({ chatId, fromId, orderRef, status, catatan='Update via Telegram' }) {
    const tech = await findTechnicianByTelegram(fromId, chatId);
    if (!tech) return sendTelegramPlain(chatId, 'Akun teknisi belum aktif/terdaftar.');
    const newStatus = statusInstallFromBot(status);
    const allowed = ['DITERIMA','JALAN','ON_SITE','PROSES','MENUNGGU_AKTIVASI','SELESAI','ESKALASI','BATAL'];
    if (!allowed.includes(newStatus)) return sendTelegramPlain(chatId, 'Status order tidak valid. Pakai: diterima, jalan, onsite, proses, aktivasi, selesai, eskalasi.');
    const oRes = await pool.query(`SELECT io.*,p.nama,p.kode_prospect FROM installation_orders io JOIN prospects p ON p.id=io.prospect_id WHERE (io.id::text=$1 OR io.kode_order=$1) LIMIT 1`, [String(orderRef)]);
    if (!oRes.rows.length) return sendTelegramPlain(chatId, 'Order pemasangan tidak ditemukan.');
    const order = oRes.rows[0];
    if (order.assigned_to !== tech.username) return sendTelegramPlain(chatId, 'Order pemasangan ini bukan assign untuk akun teknisi Anda.');
    const statusLama = order.status;
    await updateInstallationStatus(order.id, newStatus, tech.username, catatan);
    await pool.query(`UPDATE prospects SET status=$1, updated_at=NOW() WHERE id=$2 AND status IS DISTINCT FROM 'AKTIF'`, [prospectStatusFromOrderStatus(newStatus), order.prospect_id]);
    await pool.query(`INSERT INTO activity_log (actor_user,actor_role,action,entity_type,entity_id,description,metadata) VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb)`, [tech.username,'teknisi','telegram_update_installation','installation_order',String(order.id),`Teknisi ${tech.nama || tech.username} update order ${order.kode_order}: ${statusLama} → ${newStatus}`, JSON.stringify({ source:'telegram', chat_id:chatId })]);
    await createDashboardNotification({ tipe:'install_update', title:`🧰 Teknisi update pemasangan ${order.kode_order}`, message:`${tech.nama || tech.username}: ${statusLama} → ${newStatus}. ${catatan || ''}`, url:`/admin/pemasangan/${order.id}`, targetRole:'admin', metadata:{ order_id:order.id, teknisi:tech.username, status:newStatus } });
    await sendTelegramPlain(chatId, `✅ Status order ${order.kode_order} diperbarui: ${statusLama} → ${newStatus}`);
}
async function handleTelegramUpdate(update) {
    try {
        if (update.callback_query) {
            const cb = update.callback_query;
            const data = cb.data || '';
            if (data.startsWith('regrole:')) {
                await handleTelegramRegisterRoleCallback(cb);
                return;
            }
            if (data.startsWith('st:')) {
                const [, ticketId, status] = data.split(':');
                await telegramApi('answerCallbackQuery', { callback_query_id: cb.id, text:'Memproses update...' });
                await updateTicketFromTelegram({ chatId: cb.message?.chat?.id || cb.from.id, fromId: cb.from.id, ticketRef: ticketId, status, catatan:'Update dari tombol Telegram' });
            }
            if (data.startsWith('wo:')) {
                const [, orderId, status] = data.split(':');
                await telegramApi('answerCallbackQuery', { callback_query_id: cb.id, text:'Memproses update order...' });
                await updateInstallFromTelegram({ chatId: cb.message?.chat?.id || cb.from.id, fromId: cb.from.id, orderRef: orderId, status, catatan:'Update order dari tombol Telegram' });
            }
            return;
        }
        const msg = update.message;
        if (!msg || !msg.text) return;
        const chatId = msg.chat.id;
        const fromId = msg.from?.id || chatId;
        const text = msg.text.trim();
        if (await processTelegramRegistrationText({ chatId, fromId, text })) return;
        if (/^\/(ping|cek|test)/i.test(text)) return sendTelegramPlain(chatId, `✅ Bot ${APP_NAME} aktif. Ketik /daftar untuk daftar akun.`);
        if (/^\/start/i.test(text)) return sendTelegramPlain(chatId, telegramWelcomeText());
        if (/^\/daftar/i.test(text)) return registerUserFromTelegram({ chatId, fromId, text });
        if (/^\/tiket/i.test(text)) return listTechnicianTickets(chatId, fromId);
        if (/^\/order/i.test(text)) return listTechnicianInstallOrders(chatId, fromId);
        if (/^\/selesai/i.test(text)) {
            const parts = text.split(/\s+/);
            return updateTicketFromTelegram({ chatId, fromId, ticketRef:parts[1], status:'Selesai', catatan:parts.slice(2).join(' ') || 'Selesai via Telegram' });
        }
        if (/^\/status/i.test(text)) {
            const parts = text.split(/\s+/);
            return updateTicketFromTelegram({ chatId, fromId, ticketRef:parts[1], status:parts[2], catatan:parts.slice(3).join(' ') || 'Update via Telegram' });
        }
        if (/^\/wo/i.test(text)) {
            const parts = text.split(/\s+/);
            return updateInstallFromTelegram({ chatId, fromId, orderRef:parts[1], status:parts[2], catatan:parts.slice(3).join(' ') || 'Update order via Telegram' });
        }
    } catch(e) { console.error('[TelegramBot]', e.message); }
}
let telegramPollingBusy = false;
async function pollTelegramUpdatesOnce() {
    if (!process.env.TELEGRAM_BOT_TOKEN || telegramPollingBusy) return;
    telegramPollingBusy = true;
    try {
        const res = await axios.get(`https://api.telegram.org/bot${process.env.TELEGRAM_BOT_TOKEN}/getUpdates`, {
            params:{
                offset: telegramPollingOffset + 1,
                timeout: 10,
                allowed_updates: JSON.stringify(['message','callback_query'])
            },
            timeout: 15000
        });
        const updates = res.data?.result || [];
        for (const u of updates) {
            telegramPollingOffset = Math.max(telegramPollingOffset, u.update_id);
            await handleTelegramUpdate(u);
        }
    } catch(e) {
        const msg = e.response?.data?.description || e.message;
        console.error('[TelegramPolling]', msg);
        if (/webhook/i.test(String(msg || ''))) {
            console.error('[TelegramPolling] Bot masih memakai webhook. Set TELEGRAM_DELETE_WEBHOOK_ON_POLLING=true atau hapus webhook di BotFather/API.');
        }
    } finally {
        telegramPollingBusy = false;
    }
}
async function startTelegramPolling() {
    if (!process.env.TELEGRAM_BOT_TOKEN) {
        console.log('🤖 Telegram bot nonaktif: TELEGRAM_BOT_TOKEN kosong');
        return;
    }
    if (!TELEGRAM_POLLING_ENABLED) {
        console.log('🤖 Telegram bot polling nonaktif: TELEGRAM_POLLING_ENABLED=false');
        return;
    }
    console.log('🤖 Telegram bot polling aktif');
    if (TELEGRAM_DELETE_WEBHOOK_ON_POLLING) {
        try {
            await telegramApi('deleteWebhook', { drop_pending_updates:false });
            console.log('🤖 Telegram webhook dibersihkan, polling siap menerima /daftar');
        } catch(e) {
            console.error('[TelegramPolling] Gagal deleteWebhook:', e.response?.data?.description || e.message);
        }
    }
    await pollTelegramUpdatesOnce();
    setInterval(pollTelegramUpdatesOnce, parseInt(process.env.TELEGRAM_POLL_INTERVAL_MS || '4500'));
}

app.get('/telegram/ping', async (req, res) => {
    res.json({
        ok: true,
        app: APP_NAME,
        bot_token_configured: Boolean(process.env.TELEGRAM_BOT_TOKEN),
        polling_enabled: TELEGRAM_POLLING_ENABLED,
        delete_webhook_on_polling: TELEGRAM_DELETE_WEBHOOK_ON_POLLING
    });
});

app.post('/telegram/webhook', async (req, res) => {
    try {
        const expectedSecret = process.env.TELEGRAM_WEBHOOK_SECRET;
        if (expectedSecret && req.get('X-Telegram-Bot-Api-Secret-Token') !== expectedSecret) {
            return res.status(403).json({ ok:false, error:'invalid webhook secret' });
        }
        await handleTelegramUpdate(req.body || {});
        res.json({ ok:true });
    } catch(e) {
        console.error('[TelegramWebhook]', e.message);
        res.status(500).json({ ok:false });
    }
});


async function ensureProfileColumns() {
    try {
        // Kolom lama aman di-ALTER karena memakai IF NOT EXISTS.
        // Ini penting untuk database yang sudah jalan dari v9 lama.
        await pool.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS email TEXT`);
        await pool.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS no_hp VARCHAR(30)`);
        await pool.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS telegram_chat_id TEXT`);
        await pool.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS area TEXT`);
        await pool.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS foto_profile_path TEXT`);
        await pool.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS foto_profile_name TEXT`);
        await pool.query(`ALTER TABLE users ADD COLUMN IF NOT EXISTS registration_status TEXT DEFAULT 'approved'`);
        await pool.query(`UPDATE users SET registration_status=CASE WHEN aktif IS FALSE THEN 'pending' ELSE 'approved' END WHERE registration_status IS NULL`);
    } catch(e) {
        console.warn('[ProfileMigration] Gagal memastikan kolom users:', e.message);
    }
}


async function ensureWarehouseOntSchema() {
    try {
        await pool.query(`CREATE TABLE IF NOT EXISTS warehouse_ont_batches (
            id SERIAL PRIMARY KEY,
            batch_code VARCHAR(80) UNIQUE NOT NULL,
            item_id INTEGER REFERENCES inventory_items(id) ON DELETE SET NULL,
            merk TEXT,
            tipe TEXT,
            supplier TEXT,
            jumlah_fisik INTEGER DEFAULT 0,
            jumlah_sn INTEGER DEFAULT 0,
            no_surat_jalan TEXT,
            referensi TEXT,
            catatan TEXT,
            movement_id INTEGER REFERENCES inventory_movements(id) ON DELETE SET NULL,
            created_by VARCHAR(50),
            created_at TIMESTAMP DEFAULT NOW()
        )`);
        await pool.query(`CREATE TABLE IF NOT EXISTS warehouse_ont_units (
            id SERIAL PRIMARY KEY,
            batch_id INTEGER REFERENCES warehouse_ont_batches(id) ON DELETE SET NULL,
            item_id INTEGER REFERENCES inventory_items(id) ON DELETE SET NULL,
            sn_ont VARCHAR(120) UNIQUE NOT NULL,
            merk TEXT,
            tipe TEXT,
            status VARCHAR(30) DEFAULT 'STOK_WAREHOUSE',
            teknisi_username VARCHAR(50),
            movement_in_id INTEGER REFERENCES inventory_movements(id) ON DELETE SET NULL,
            movement_out_id INTEGER REFERENCES inventory_movements(id) ON DELETE SET NULL,
            installation_order_id INTEGER REFERENCES installation_orders(id) ON DELETE SET NULL,
            id_vryx VARCHAR(40) REFERENCES pelanggan(id_vryx) ON DELETE SET NULL,
            catatan TEXT,
            created_by VARCHAR(50),
            created_at TIMESTAMP DEFAULT NOW(),
            updated_at TIMESTAMP DEFAULT NOW()
        )`);
        await pool.query(`CREATE INDEX IF NOT EXISTS idx_warehouse_ont_units_status ON warehouse_ont_units(status)`);
        await pool.query(`CREATE INDEX IF NOT EXISTS idx_warehouse_ont_units_teknisi ON warehouse_ont_units(teknisi_username)`);
        await pool.query(`CREATE INDEX IF NOT EXISTS idx_warehouse_ont_units_batch ON warehouse_ont_units(batch_id)`);
        await pool.query(`CREATE INDEX IF NOT EXISTS idx_warehouse_ont_batches_date ON warehouse_ont_batches(created_at DESC)`);
    } catch(e) {
        console.warn('[WarehouseONTMigration] Gagal memastikan tabel ONT:', e.message);
    }
}

// ============================================================
// ERROR HANDLER
// ============================================================
app.use((err, req, res, next) => {
    if (err && err.code === 'EBADCSRFTOKEN') {
        return res.status(403).send('Invalid CSRF token. Silakan refresh halaman lalu coba lagi.');
    }
    next(err);
});

// ============================================================
const PORT = process.env.PORT || 3000;
app.listen(PORT, async () => {
    await ensureProfileColumns();
    await ensureWarehouseOntSchema();
    console.log(`✅ ${APP_NAME} v9 aktif → http://localhost:${PORT}`);
    startTelegramPolling();
});
