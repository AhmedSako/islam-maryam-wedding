require('dotenv').config();
const express = require('express');
const multer = require('multer');
const rateLimit = require('express-rate-limit');
const cloudinary = require('cloudinary').v2;
const crypto = require('crypto');
const path = require('path');

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '30kb' }));
app.use(express.static(path.join(__dirname)));
app.use('/api/', rateLimit({ windowMs: 60 * 1000, limit: 20, standardHeaders: true, legacyHeaders: false }));
app.use('/api/admin/login', rateLimit({ windowMs: 15 * 60 * 1000, limit: 8, standardHeaders: true, legacyHeaders: false }));

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 8 * 1024 * 1024, files: 8 },
  fileFilter: (_req, file, cb) => cb(null, ['image/jpeg', 'image/png', 'image/webp'].includes(file.mimetype))
});

cloudinary.config({
  cloud_name: process.env.CLOUDINARY_CLOUD_NAME,
  api_key: process.env.CLOUDINARY_API_KEY,
  api_secret: process.env.CLOUDINARY_API_SECRET
});

const SUPABASE_URL = (process.env.SUPABASE_URL || '').replace(/\/$/, '');
const SUPABASE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || '';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const SESSION_SECRET = process.env.SESSION_SECRET || '';
const dbReady = () => Boolean(SUPABASE_URL && SUPABASE_KEY);
const storageReady = () => Boolean(process.env.CLOUDINARY_CLOUD_NAME && process.env.CLOUDINARY_API_KEY && process.env.CLOUDINARY_API_SECRET);

async function dbRequest(table, { method = 'GET', query = '', body, prefer = 'return=representation' } = {}) {
  if (!dbReady()) throw new Error('Database is not configured');
  const response = await fetch(`${SUPABASE_URL}/rest/v1/${table}${query}`, {
    method,
    headers: {
      apikey: SUPABASE_KEY,
      Authorization: `Bearer ${SUPABASE_KEY}`,
      'Content-Type': 'application/json',
      Prefer: prefer
    },
    body: body === undefined ? undefined : JSON.stringify(body)
  });
  const text = await response.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { data = text; }
  if (!response.ok) throw new Error(data?.message || data?.hint || `Database request failed (${response.status})`);
  return data;
}

function sign(value) {
  return crypto.createHmac('sha256', SESSION_SECRET).update(value).digest('base64url');
}
function makeSession() {
  const expires = Date.now() + 7 * 24 * 60 * 60 * 1000;
  const payload = String(expires);
  return `${payload}.${sign(payload)}`;
}
function validSession(value) {
  if (!value || !SESSION_SECRET) return false;
  const [expires, signature] = value.split('.');
  if (!expires || !signature || Number(expires) < Date.now()) return false;
  const expected = sign(expires);
  const a = Buffer.from(signature);
  const b = Buffer.from(expected);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
function requireAdmin(req, res, next) {
  const cookies = Object.fromEntries((req.headers.cookie || '').split(';').map(x => x.trim().split('=').map(decodeURIComponent)).filter(x => x.length === 2));
  if (!validSession(cookies.wedding_admin)) return res.status(401).json({ error: 'يلزم تسجيل دخول صاحب الدعوة' });
  next();
}

app.get('/api/health', (_req, res) => res.json({ ok: true, database: dbReady(), imageStorage: storageReady() }));

app.post('/api/admin/login', (req, res) => {
  if (!ADMIN_PASSWORD || !SESSION_SECRET) return res.status(503).json({ error: 'إعداد دخول لوحة التحكم غير مكتمل على السيرفر' });
  const submitted = String(req.body.password || '');
  const a = Buffer.from(submitted);
  const b = Buffer.from(ADMIN_PASSWORD);
  const ok = a.length === b.length && crypto.timingSafeEqual(a, b);
  if (!ok) return res.status(401).json({ error: 'كلمة المرور غير صحيحة' });
  res.cookie('wedding_admin', makeSession(), {
    httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'strict',
    maxAge: 7 * 24 * 60 * 60 * 1000, path: '/'
  });
  res.json({ ok: true });
});
app.post('/api/admin/logout', requireAdmin, (_req, res) => {
  res.clearCookie('wedding_admin', { httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'strict', path: '/' });
  res.json({ ok: true });
});
app.get('/api/admin/me', requireAdmin, (_req, res) => res.json({ ok: true }));

app.post('/api/wish', async (req, res) => {
  try {
    const name = String(req.body.name || '').trim().slice(0, 60);
    const message = String(req.body.message || '').trim().slice(0, 1000);
    if (!name || !message) return res.status(400).json({ error: 'الاسم والرسالة مطلوبان' });
    await dbRequest('wedding_wishes', { method: 'POST', body: { name, message, status: 'pending' } });
    res.json({ ok: true, message: 'وصلت التهنئة وهي الآن قيد المراجعة' });
  } catch (e) { console.error('wish:', e.message); res.status(503).json({ error: 'تعذر حفظ التهنئة حاليًا. حاول مرة أخرى لاحقًا.' }); }
});

app.post('/api/rsvp', async (req, res) => {
  try {
    const name = String(req.body.name || '').trim().slice(0, 60);
    const status = String(req.body.status || '').trim();
    if (!name || !['حاضر', 'معتذر'].includes(status)) return res.status(400).json({ error: 'الاسم وحالة الرد مطلوبان' });
    await dbRequest('wedding_rsvps', { method: 'POST', body: { name, status } });
    res.json({ ok: true });
  } catch (e) { console.error('rsvp:', e.message); res.status(503).json({ error: 'تعذر حفظ رد الحضور حاليًا. حاول مرة أخرى.' }); }
});

function uploadBuffer(buffer) {
  return new Promise((resolve, reject) => {
    const stream = cloudinary.uploader.upload_stream({ folder: 'islam-maryam-wedding', resource_type: 'image' }, (err, result) => err ? reject(err) : resolve(result));
    stream.end(buffer);
  });
}
app.post('/api/photos', upload.array('photos', 8), async (req, res) => {
  const uploaded = [];
  try {
    if (!req.files?.length) return res.status(400).json({ error: 'لم يتم اختيار صور' });
    if (!storageReady()) throw new Error('Cloudinary is not configured');
    const name = String(req.body.name || '').trim().slice(0, 60) || null;
    for (const file of req.files) {
      const image = await uploadBuffer(file.buffer);
      uploaded.push({ url: image.secure_url, public_id: image.public_id });
    }
    await dbRequest('wedding_photos', {
      method: 'POST',
      body: uploaded.map(image => ({ name, image_url: image.url, cloudinary_public_id: image.public_id, status: 'pending' }))
    });
    res.json({ ok: true, count: uploaded.length, message: 'تم استلام الصور وهي الآن قيد المراجعة' });
  } catch (e) {
    console.error('photos:', e.message);
    // Remove images from Cloudinary if the database insert failed.
    await Promise.all(uploaded.map(x => cloudinary.uploader.destroy(x.public_id).catch(() => null)));
    res.status(503).json({ error: 'تعذر حفظ الصور حاليًا. حاول مرة أخرى لاحقًا.' });
  }
});

app.get('/api/gallery', async (_req, res) => {
  try {
    const rows = await dbRequest('wedding_photos', { query: '?select=id,image_url,created_at&status=eq.approved&order=created_at.desc&limit=60' });
    res.json({ photos: rows || [] });
  } catch (e) { console.error('gallery:', e.message); res.status(503).json({ error: 'المعرض غير متاح حاليًا' }); }
});

app.get('/api/admin/summary', requireAdmin, async (_req, res) => {
  try {
    const [wishes, photos, rsvps] = await Promise.all([
      dbRequest('wedding_wishes', { query: '?select=*&order=created_at.desc&limit=250' }),
      dbRequest('wedding_photos', { query: '?select=*&order=created_at.desc&limit=250' }),
      dbRequest('wedding_rsvps', { query: '?select=*&order=created_at.desc&limit=250' })
    ]);
    res.json({ wishes: wishes || [], photos: photos || [], rsvps: rsvps || [] });
  } catch (e) { console.error('admin summary:', e.message); res.status(503).json({ error: 'تعذر تحميل بيانات لوحة التحكم. تأكد من إعداد قاعدة البيانات.' }); }
});

const allowedTables = new Set(['wedding_wishes', 'wedding_photos']);
app.patch('/api/admin/:table/:id', requireAdmin, async (req, res) => {
  try {
    const { table, id } = req.params;
    const status = String(req.body.status || '');
    if (!allowedTables.has(table) || !/^\d+$/.test(id) || !['approved', 'rejected', 'pending'].includes(status)) return res.status(400).json({ error: 'طلب غير صالح' });
    const rows = await dbRequest(table, { method: 'PATCH', query: `?id=eq.${id}`, body: { status } });
    res.json({ ok: true, rows });
  } catch (e) { console.error('moderate:', e.message); res.status(503).json({ error: 'تعذر تحديث حالة المشاركة' }); }
});
app.delete('/api/admin/:table/:id', requireAdmin, async (req, res) => {
  try {
    const { table, id } = req.params;
    if (!allowedTables.has(table) || !/^\d+$/.test(id)) return res.status(400).json({ error: 'طلب غير صالح' });
    if (table === 'wedding_photos') {
      const rows = await dbRequest(table, { query: `?id=eq.${id}&select=cloudinary_public_id` });
      if (rows?.[0]?.cloudinary_public_id && storageReady()) await cloudinary.uploader.destroy(rows[0].cloudinary_public_id).catch(() => null);
    }
    await dbRequest(table, { method: 'DELETE', query: `?id=eq.${id}`, prefer: 'return=minimal' });
    res.json({ ok: true });
  } catch (e) { console.error('delete:', e.message); res.status(503).json({ error: 'تعذر حذف المشاركة' }); }
});

app.get('/admin', (_req, res) => res.sendFile(path.join(__dirname, 'admin.html')));
const port = process.env.PORT || 3000;
app.listen(port, () => console.log(`Wedding site running on port ${port}`));
