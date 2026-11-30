require('dotenv').config();
const express = require('express');
const multer = require('multer');
const rateLimit = require('express-rate-limit');
const crypto = require('crypto');
const path = require('path');

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '30kb' }));
app.use(express.static(__dirname));
app.get('/', (_req, res) => res.sendFile(path.join(__dirname, 'index.html')));
app.use('/api/', rateLimit({ windowMs: 60_000, limit: 20, standardHeaders: true, legacyHeaders: false }));

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 8 * 1024 * 1024, files: 8 },
  fileFilter: (_req, file, cb) =>
    cb(null, ['image/jpeg', 'image/png', 'image/webp'].includes(file.mimetype))
});

const SUPABASE_URL = (process.env.SUPABASE_URL || '').replace(/\/$/, '');
const SUPABASE_KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || '';
const STORAGE_BUCKET = process.env.SUPABASE_STORAGE_BUCKET || 'wedding-photos';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || '';
const SESSION_SECRET = process.env.SESSION_SECRET || '';
const dbReady = () => Boolean(SUPABASE_URL && SUPABASE_KEY);
const storageReady = () => dbReady();

async function supabase(pathname, options = {}) {
  if (!dbReady()) throw new Error('Supabase is not configured');
  const response = await fetch(`${SUPABASE_URL}${pathname}`, {
    ...options,
    headers: {
      apikey: SUPABASE_KEY,
      Authorization: `Bearer ${SUPABASE_KEY}`,
      ...(options.body && !(options.body instanceof Buffer) ? { 'Content-Type': 'application/json' } : {}),
      ...(options.headers || {})
    }
  });
  const raw = await response.text();
  let result = null;
  try { result = raw ? JSON.parse(raw) : null; } catch { result = raw; }
  if (!response.ok) throw new Error(result?.message || result?.error || `Supabase error ${response.status}`);
  return result;
}
const db = (table, query = '', options = {}) =>
  supabase(`/rest/v1/${table}${query}`, options);

function sign(value) {
  return crypto.createHmac('sha256', SESSION_SECRET).update(value).digest('base64url');
}
function makeSession() {
  const payload = String(Date.now() + 7 * 24 * 60 * 60 * 1000);
  return `${payload}.${sign(payload)}`;
}
function validSession(value) {
  if (!value || !SESSION_SECRET) return false;
  const [expires, signature] = value.split('.');
  if (!expires || !signature || Number(expires) < Date.now()) return false;
  const expected = Buffer.from(sign(expires));
  const actual = Buffer.from(signature);
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}
function cookieValue(req, name) {
  const part = (req.headers.cookie || '').split(';').map(x => x.trim()).find(x => x.startsWith(`${name}=`));
  return part ? decodeURIComponent(part.slice(name.length + 1)) : '';
}
function requireAdmin(req, res, next) {
  if (!validSession(cookieValue(req, 'wedding_admin'))) {
    return res.status(401).json({ error: 'يلزم تسجيل دخول صاحب الدعوة' });
  }
  next();
}
function setSessionCookie(res, value, maxAge) {
  res.setHeader('Set-Cookie',
    `wedding_admin=${encodeURIComponent(value)}; Path=/; HttpOnly; SameSite=Strict; Secure; Max-Age=${maxAge}`);
}
function storageObjectPath(id, ext) {
  return `guest-uploads/${Date.now()}-${crypto.randomUUID()}.${ext}`;
}
async function uploadPrivateImage(file) {
  const ext = file.mimetype === 'image/png' ? 'png' : file.mimetype === 'image/webp' ? 'webp' : 'jpg';
  const objectPath = storageObjectPath(0, ext);
  await supabase(`/storage/v1/object/${encodeURIComponent(STORAGE_BUCKET)}/${objectPath.split('/').map(encodeURIComponent).join('/')}`, {
    method: 'POST',
    headers: { 'Content-Type': file.mimetype, 'x-upsert': 'false' },
    body: file.buffer
  });
  return objectPath;
}
async function signedImageUrl(objectPath) {
  const result = await supabase(`/storage/v1/object/sign/${encodeURIComponent(STORAGE_BUCKET)}/${objectPath.split('/').map(encodeURIComponent).join('/')}`, {
    method: 'POST',
    body: JSON.stringify({ expiresIn: 300 })
  });
  const signed = result?.signedURL || result?.signedUrl;
  return signed ? (signed.startsWith('http') ? signed : `${SUPABASE_URL}/storage/v1${signed}`) : null;
}
async function deleteStorageObject(objectPath) {
  if (!objectPath) return;
  await supabase(`/storage/v1/object/${encodeURIComponent(STORAGE_BUCKET)}/${objectPath.split('/').map(encodeURIComponent).join('/')}`, { method: 'DELETE' });
}

async function downloadStorageObject(objectPath) {
  if (!objectPath) throw new Error('Missing storage path');
  const encoded = objectPath.split('/').map(encodeURIComponent).join('/');
  const response = await fetch(`${SUPABASE_URL}/storage/v1/object/${encodeURIComponent(STORAGE_BUCKET)}/${encoded}`, {
    headers: { apikey: SUPABASE_KEY, Authorization: `Bearer ${SUPABASE_KEY}` }
  });
  if (!response.ok) throw new Error(`Storage download failed: ${response.status}`);
  return Buffer.from(await response.arrayBuffer());
}
function safeFilePart(value) {
  return String(value || 'guest').replace(/[\\/:*?"<>|\u0000-\u001f]/g, '_').trim().slice(0, 50) || 'guest';
}
function crc32(buffer) {
  let crc = 0xffffffff;
  for (const byte of buffer) {
    crc ^= byte;
    for (let i = 0; i < 8; i++) crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
  }
  return (crc ^ 0xffffffff) >>> 0;
}
function makeZip(files) {
  const zlib = require('zlib');
  const local = [], central = [];
  let offset = 0;
  for (const file of files) {
    const name = Buffer.from(file.name, 'utf8');
    const compressed = zlib.deflateRawSync(file.data);
    const crc = crc32(file.data);
    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0);
    localHeader.writeUInt16LE(20, 4); localHeader.writeUInt16LE(0x0800, 6);
    localHeader.writeUInt16LE(8, 8); localHeader.writeUInt32LE(crc, 14);
    localHeader.writeUInt32LE(compressed.length, 18); localHeader.writeUInt32LE(file.data.length, 22);
    localHeader.writeUInt16LE(name.length, 26);
    local.push(localHeader, name, compressed);
    const centralHeader = Buffer.alloc(46);
    centralHeader.writeUInt32LE(0x02014b50, 0);
    centralHeader.writeUInt16LE(20, 4); centralHeader.writeUInt16LE(20, 6);
    centralHeader.writeUInt16LE(0x0800, 8); centralHeader.writeUInt16LE(8, 10);
    centralHeader.writeUInt32LE(crc, 16); centralHeader.writeUInt32LE(compressed.length, 20);
    centralHeader.writeUInt32LE(file.data.length, 24); centralHeader.writeUInt16LE(name.length, 28);
    centralHeader.writeUInt32LE(offset, 42);
    central.push(centralHeader, name);
    offset += localHeader.length + name.length + compressed.length;
  }
  const centralSize = central.reduce((n, b) => n + b.length, 0);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0); end.writeUInt16LE(files.length, 8);
  end.writeUInt16LE(files.length, 10); end.writeUInt32LE(centralSize, 12);
  end.writeUInt32LE(offset, 16);
  return Buffer.concat([...local, ...central, end]);
}
function attachmentName(res, filename) {
  const ascii = filename.replace(/[^\x20-\x7E]/g, '_').replace(/"/g, '');
  res.setHeader('Content-Disposition', `attachment; filename="${ascii}"; filename*=UTF-8''${encodeURIComponent(filename)}`);
}

app.get('/api/health', (_req, res) => res.json({
  ok: true, database: dbReady(), imageStorage: storageReady(), storageBucket: STORAGE_BUCKET
}));

app.post('/api/admin/login', rateLimit({ windowMs: 15 * 60_000, limit: 8 }), (req, res) => {
  if (!ADMIN_PASSWORD || !SESSION_SECRET) return res.status(503).json({ error: 'إعداد دخول لوحة التحكم غير مكتمل على السيرفر' });
  const a = Buffer.from(String(req.body?.password || ''));
  const b = Buffer.from(ADMIN_PASSWORD);
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return res.status(401).json({ error: 'كلمة المرور غير صحيحة' });
  }
  setSessionCookie(res, makeSession(), 7 * 24 * 60 * 60);
  res.json({ ok: true });
});
app.post('/api/admin/logout', requireAdmin, (_req, res) => {
  setSessionCookie(res, '', 0);
  res.json({ ok: true });
});
app.get('/api/admin/me', requireAdmin, (_req, res) => res.json({ ok: true }));

app.post('/api/wish', async (req, res) => {
  try {
    const guest_name = String(req.body?.name || req.body?.guest_name || '').trim().slice(0, 60);
    const message = String(req.body?.message || '').trim().slice(0, 1000);
    if (!guest_name || !message) return res.status(400).json({ error: 'الاسم والرسالة مطلوبان' });
    await db('wedding_wishes', '', { method: 'POST', body: JSON.stringify({ guest_name, message }) });
    res.json({ ok: true, message: 'وصلت التهنئة بنجاح ❤️' });
  } catch (e) {
    console.error('wish:', e.message);
    res.status(503).json({ error: 'تعذر حفظ التهنئة حاليًا. حاول مرة أخرى لاحقًا.' });
  }
});

app.post('/api/rsvp', async (req, res) => {
  try {
    const guest_name = String(req.body?.name || req.body?.guest_name || '').trim().slice(0, 60);
    const attendance = String(req.body?.status || req.body?.attendance || '').trim();
    if (!guest_name || !['حاضر', 'معتذر'].includes(attendance)) {
      return res.status(400).json({ error: 'الاسم وحالة الرد مطلوبان' });
    }
    await db('wedding_rsvps', '', { method: 'POST', body: JSON.stringify({ guest_name, attendance }) });
    res.json({ ok: true });
  } catch (e) {
    console.error('rsvp:', e.message);
    res.status(503).json({ error: 'تعذر حفظ رد الحضور حاليًا. حاول مرة أخرى.' });
  }
});

app.post('/api/photos', upload.array('photos', 8), async (req, res) => {
  const saved = [];
  try {
    if (!req.files?.length) return res.status(400).json({ error: 'لم يتم اختيار صور' });
    const guest_name = String(req.body?.name || req.body?.guest_name || 'ضيف').trim().slice(0, 60) || 'ضيف';
    for (const file of req.files) {
      const objectPath = await uploadPrivateImage(file);
      saved.push(objectPath);
      await db('wedding_photos', '', {
        method: 'POST',
        body: JSON.stringify({ guest_name, image_url: objectPath })
      });
    }
    res.json({ ok: true, count: saved.length, message: 'تم استلام الصور بنجاح' });
  } catch (e) {
    console.error('photos:', e.message);
    await Promise.all(saved.map(x => deleteStorageObject(x).catch(() => null)));
    res.status(503).json({ error: 'تعذر حفظ الصور حاليًا. حاول مرة أخرى لاحقًا.' });
  }
});

// لا يوجد معرض عام للصور؛ عرض الصور متاح للمدير المسجل فقط.
app.get('/api/gallery', (_req, res) => res.json({ photos: [] }));

// Downloads are protected by the same admin session as the dashboard.
app.get('/api/admin/photos/:id/download', requireAdmin, async (req, res) => {
  try {
    if (!/^\d+$/.test(req.params.id)) return res.status(400).json({ error: 'طلب غير صالح' });
    const rows = await db('wedding_photos', `?id=eq.${req.params.id}&select=id,guest_name,image_url`);
    if (!rows?.length) return res.status(404).json({ error: 'الصورة غير موجودة' });
    const photo = rows[0];
    const data = await downloadStorageObject(photo.image_url);
    const ext = /\.(png|webp|jpe?g)$/i.exec(photo.image_url || '')?.[1]?.replace('jpeg','jpg') || 'jpg';
    attachmentName(res, `${safeFilePart(photo.guest_name)}-${photo.id}.${ext}`);
    res.setHeader('Content-Type', ext === 'png' ? 'image/png' : ext === 'webp' ? 'image/webp' : 'image/jpeg');
    res.setHeader('Content-Length', data.length);
    res.send(data);
  } catch (e) {
    console.error('photo download:', e.message);
    res.status(503).json({ error: 'تعذر تحميل الصورة' });
  }
});
app.get('/api/admin/photos/download-all', requireAdmin, async (_req, res) => {
  try {
    const photos = await db('wedding_photos', '?select=id,guest_name,image_url&order=created_at.asc&limit=500');
    if (!photos?.length) return res.status(404).json({ error: 'لا توجد صور لتحميلها' });
    const files = [];
    for (const photo of photos) {
      const data = await downloadStorageObject(photo.image_url);
      const ext = /\.(png|webp|jpe?g)$/i.exec(photo.image_url || '')?.[1]?.replace('jpeg','jpg') || 'jpg';
      files.push({ name: `${safeFilePart(photo.guest_name)}-${photo.id}.${ext}`, data });
    }
    const zip = makeZip(files);
    attachmentName(res, 'islam-maryam-guest-photos.zip');
    res.setHeader('Content-Type', 'application/zip');
    res.setHeader('Content-Length', zip.length);
    res.send(zip);
  } catch (e) {
    console.error('all photos download:', e.message);
    res.status(503).json({ error: 'تعذر تجهيز ملف الصور' });
  }
});

app.get('/api/admin/summary', requireAdmin, async (_req, res) => {
  try {
    const [wishes, photos, rsvps] = await Promise.all([
      db('wedding_wishes', '?select=*&order=created_at.desc&limit=250'),
      db('wedding_photos', '?select=*&order=created_at.desc&limit=250'),
      db('wedding_rsvps', '?select=*&order=created_at.desc&limit=250')
    ]);
    const photosWithUrls = await Promise.all((photos || []).map(async photo => ({
      ...photo,
      private_preview_url: await signedImageUrl(photo.image_url).catch(() => null)
    })));
    res.json({ wishes: wishes || [], photos: photosWithUrls, rsvps: rsvps || [] });
  } catch (e) {
    console.error('admin summary:', e.message);
    res.status(503).json({ error: 'تعذر تحميل بيانات لوحة التحكم. تأكد من إعداد قاعدة البيانات والتخزين.' });
  }
});

const allowedTables = new Set(['wedding_wishes', 'wedding_photos']);
app.delete('/api/admin/:table/:id', requireAdmin, async (req, res) => {
  try {
    const { table, id } = req.params;
    if (!allowedTables.has(table) || !/^\d+$/.test(id)) return res.status(400).json({ error: 'طلب غير صالح' });
    if (table === 'wedding_photos') {
      const rows = await db(table, `?id=eq.${id}&select=image_url`);
      if (rows?.[0]?.image_url) await deleteStorageObject(rows[0].image_url).catch(err => console.error('storage delete:', err.message));
    }
    await db(table, `?id=eq.${id}`, { method: 'DELETE' });
    res.json({ ok: true });
  } catch (e) {
    console.error('delete:', e.message);
    res.status(503).json({ error: 'تعذر حذف المشاركة' });
  }
});

app.get('/admin', (_req, res) => res.sendFile(path.join(__dirname, 'admin.html')));

if (require.main === module) {
  const port = process.env.PORT || 3000;
  app.listen(port, () => console.log(`Wedding site running on port ${port}`));
}
module.exports = app;
