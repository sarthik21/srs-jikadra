require('dotenv').config();
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const nodemailer = require('nodemailer');

const PORT = Number(process.env.PORT) || 3000;
const APP_NAME = process.env.APP_NAME || 'My Shopping Code';
const EMAIL_USER = (process.env.EMAIL_USER || 'sart21112011@gmail.com').trim();
const EMAIL_PASS = (process.env.EMAIL_PASS || '').trim();
const OTP_SECRET = process.env.OTP_SECRET || 'my_fixed_secret_key_2026';

// Admin fixed credentials
const ADMIN_EMAIL = 'sart21112011@gmail.com';
const ADMIN_PASS = 'srs';

const transporter = (EMAIL_USER && EMAIL_PASS)
  ? nodemailer.createTransport({
      service: 'gmail',
      auth: { user: EMAIL_USER, pass: EMAIL_PASS }
    })
  : null;

const otpStore = new Map();
const DATA_FILE = path.join(__dirname, 'data.json');

function loadData() {
  if (!fs.existsSync(DATA_FILE)) {
    return { users: [], sellers: [], products: [], orders: [], sessions: {} };
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
    return {
      users: parsed.users || [],
      sellers: parsed.sellers || [],
      products: parsed.products || [],
      orders: parsed.orders || [],
      sessions: parsed.sessions || {}
    };
  } catch {
    return { users: [], sellers: [], products: [], orders: [], sessions: {} };
  }
}

function saveData(data) {
  fs.writeFileSync(DATA_FILE, JSON.stringify(data, null, 2), 'utf8');
}

function createToken(payload) {
  const token = crypto.randomBytes(24).toString('hex');
  const data = loadData();
  data.sessions[token] = { ...payload, createdAt: Date.now() };
  saveData(data);
  return token;
}

function getSession(req) {
  const auth = req.headers['authorization'] || '';
  const token = auth.replace(/^Bearer\s+/i, '').trim();
  if (!token) return null;
  return loadData().sessions[token] || null;
}

function sendJson(res, statusCode, obj) {
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization'
  });
  res.end(JSON.stringify(obj));
}

function parseJsonBody(req) {
  return new Promise((resolve, reject) => {
    let body = '';
    req.on('data', chunk => {
      body += chunk.toString();
      if (body.length > 10 * 1024 * 1024) {
        reject(new Error('File too large'));
        req.destroy();
      }
    });
    req.on('end', () => {
      try { resolve(JSON.parse(body || '{}')); }
      catch (err) { reject(err); }
    });
    req.on('error', reject);
  });
}

function serveHtml(res, fileName) {
  fs.readFile(path.join(__dirname, fileName), 'utf8', (err, content) => {
    if (err) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end(`${fileName} not found.`);
    }
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(content);
  });
}

async function sendOtp(email, roleLabel) {
  const otp = crypto.randomInt(100000, 1000000).toString();
  otpStore.set(`${roleLabel}:${email}`, {
    hash: crypto.createHmac('sha256', OTP_SECRET).update(`${email}:${otp}`).digest('hex'),
    expiresAt: Date.now() + 5 * 60 * 1000
  });
  console.log(`\n🔑 [${roleLabel} OTP] Email: ${email} | OTP: ${otp}\n`);

  if (!transporter) return { ok: true, message: 'OTP જનરેટ થયો! CMD માં જુઓ.' };
  try {
    await transporter.sendMail({
      from: `"${APP_NAME}" <${EMAIL_USER}>`,
      to: email,
      replyTo: EMAIL_USER,
      priority: 'high',
      headers: { 'X-Priority': '1', 'X-MSMail-Priority': 'High', 'Importance': 'high' },
      subject: `${otp} is your ${APP_NAME} ${roleLabel} OTP`,
      text: `Your ${roleLabel} OTP is: ${otp}. Valid for 5 minutes.`
    });
    return { ok: true, message: 'OTP ઈમેલ પર મોકલી દેવામાં આવ્યો છે!' };
  } catch (err) {
    console.error('Email error:', err.message);
    return { ok: true, message: 'ઈમેલ ન ગયો. CMD માં બતાવેલ OTP વાપરો.' };
  }
}

function verifyOtp(email, otp, roleLabel) {
  const key = `${roleLabel}:${email}`;
  const rec = otpStore.get(key);
  if (!rec) return { ok: false, message: 'પહેલા OTP મોકલો.' };
  if (Date.now() > rec.expiresAt) {
    otpStore.delete(key);
    return { ok: false, message: 'OTP ની સમયમર્યાદા પૂરી થઈ ગઈ.' };
  }
  const incoming = crypto.createHmac('sha256', OTP_SECRET).update(`${email}:${otp}`).digest('hex');
  if (!crypto.timingSafeEqual(Buffer.from(rec.hash, 'hex'), Buffer.from(incoming, 'hex'))) {
    return { ok: false, message: 'ખોટો OTP કોડ!' };
  }
  otpStore.delete(key);
  return { ok: true };
}

const server = http.createServer(async (req, res) => {
  if (req.method === 'OPTIONS') {
    res.writeHead(204, {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, Authorization'
    });
    return res.end();
  }

  // Pages
  if (req.method === 'GET' && req.url === '/') return serveHtml(res, 'index.html');
  if (req.method === 'GET' && req.url === '/admin') return serveHtml(res, 'admin.html');
  if (req.method === 'GET' && req.url === '/seller') return serveHtml(res, 'seller.html');

  // Public Products
  if (req.method === 'GET' && req.url === '/api/products') {
    return sendJson(res, 200, { success: true, products: loadData().products });
  }

  // Admin Protected Data
  if (req.method === 'GET' && req.url === '/api/admin/data') {
    const sess = getSession(req);
    if (!sess || sess.role !== 'admin') return sendJson(res, 401, { success: false, message: 'Admin login required.' });
    const { sessions, ...rest } = loadData();
    return sendJson(res, 200, { success: true, ...rest });
  }

  // Seller Protected Data
  if (req.method === 'GET' && req.url === '/api/seller/data') {
    const sess = getSession(req);
    if (!sess || sess.role !== 'seller') return sendJson(res, 401, { success: false, message: 'Seller login required.' });
    const data = loadData();
    const seller = data.sellers.find(s => s.email === sess.email);
    if (!seller) return sendJson(res, 404, { success: false, message: 'Seller not found.' });

    const myProducts = data.products.filter(p => p.sellerEmail === sess.email);
    const myOrders = data.orders
      .map(o => {
        const myItems = (o.items || []).filter(i => i.sellerEmail === sess.email);
        if (!myItems.length) return null;
        return { ...o, items: myItems, sellerTotal: myItems.reduce((s, i) => s + (i.price * i.qty), 0) };
      })
      .filter(Boolean);

    return sendJson(res, 200, { success: true, seller, products: myProducts, orders: myOrders });
  }

  if (req.method === 'POST') {
    try {
      const parsed = await parseJsonBody(req);

      // ADMIN LOGIN (Email + Password: srs)
      if (req.url === '/api/admin/login') {
        const email = (parsed.email || '').trim().toLowerCase();
        const password = String(parsed.password || '').trim();
        if (email !== ADMIN_EMAIL || password !== ADMIN_PASS) {
          return sendJson(res, 401, { success: false, message: 'ખોટું Admin Email અથવા Password!' });
        }
        const token = createToken({ role: 'admin', email, name: 'Super Admin' });
        return sendJson(res, 200, { success: true, token });
      }

      // ADMIN APPROVE / REJECT SELLER
      if (req.url === '/api/admin/seller-status') {
        const sess = getSession(req);
        if (!sess || sess.role !== 'admin') return sendJson(res, 401, { success: false, message: 'Admin login required.' });
        const data = loadData();
        const seller = data.sellers.find(s => s.email === parsed.email);
        if (!seller) return sendJson(res, 404, { success: false, message: 'Seller not found.' });
        seller.status = parsed.status; // 'approved' or 'rejected'
        seller.reviewedAt = new Date().toLocaleString();
        saveData(data);
        return sendJson(res, 200, { success: true, seller });
      }

      // ADMIN CLEAR ALL
      if (req.url === '/api/admin/clear-all') {
        const sess = getSession(req);
        if (!sess || sess.role !== 'admin') return sendJson(res, 401, { success: false, message: 'Admin login required.' });
        const data = loadData();
        data.products = [];
        data.orders = [];
        saveData(data);
        return sendJson(res, 200, { success: true });
      }

      // SELLER OTP
      if (req.url === '/api/seller/send-otp') {
        const email = (parsed.email || '').trim().toLowerCase();
        const r = await sendOtp(email, 'Seller');
        return sendJson(res, 200, { success: r.ok, message: r.message });
      }
      if (req.url === '/api/seller/verify-otp') {
        const email = (parsed.email || '').trim().toLowerCase();
        const c = verifyOtp(email, (parsed.otp || '').trim(), 'Seller');
        if (!c.ok) return sendJson(res, 400, { success: false, message: c.message });

        const data = loadData();
        let seller = data.sellers.find(s => s.email === email);
        if (!seller) {
          seller = {
            email, name: '', shopName: '', phone: '', address: '',
            city: '', state: '', gst: '', bankAccount: '', ifsc: '',
            status: 'incomplete', requestedAt: null, approvalDeadline: null,
            createdAt: new Date().toLocaleString()
          };
          data.sellers.push(seller);
          saveData(data);
        }
        const token = createToken({ role: 'seller', email, name: seller.name || email });
        return sendJson(res, 200, { success: true, token, seller });
      }

      // SELLER SUBMIT DETAILS (24-Hour Timer Starts)
      if (req.url === '/api/seller/submit-details') {
        const sess = getSession(req);
        if (!sess || sess.role !== 'seller') return sendJson(res, 401, { success: false, message: 'Login required.' });
        const data = loadData();
        const seller = data.sellers.find(s => s.email === sess.email);
        if (!seller) return sendJson(res, 404, { success: false, message: 'Seller not found.' });

        const d = parsed.details || {};
        seller.name = (d.name || '').trim();
        seller.shopName = (d.shopName || '').trim();
        seller.phone = (d.phone || '').trim();
        seller.address = (d.address || '').trim();
        seller.city = (d.city || '').trim();
        seller.state = (d.state || '').trim();
        seller.gst = (d.gst || '').trim();
        seller.bankAccount = (d.bankAccount || '').trim();
        seller.ifsc = (d.ifsc || '').trim();
        if (seller.status !== 'approved') {
          seller.status = 'pending';
          seller.requestedAt = Date.now();
          seller.approvalDeadline = Date.now() + 24 * 60 * 60 * 1000;
        }
        saveData(data);
        return sendJson(res, 200, { success: true, seller });
      }

      // PRODUCT UPLOAD (Approved Sellers Only)
      if (req.url === '/api/products/add') {
        const sess = getSession(req);
        if (!sess || sess.role !== 'seller') return sendJson(res, 401, { success: false, message: 'Seller login required.' });
        const data = loadData();
        const seller = data.sellers.find(s => s.email === sess.email);
        if (!seller || seller.status !== 'approved') {
          return sendJson(res, 403, { success: false, message: 'એડમિન તરફથી પરમિશન (Approval) મળી નથી.' });
        }
        const p = parsed.product;
        const newProduct = {
          id: Date.now(), sellerEmail: sess.email, sellerName: seller.shopName || seller.name,
          name: p.name.trim(), cat: p.cat || 'Women Ethnic', price: Number(p.price),
          mrp: Number(p.mrp) || Number(p.price),
          sizes: (p.sizes || 'Free Size').split(',').map(s => s.trim()).filter(Boolean),
          desc: p.desc || '', image: p.image || '', createdAt: new Date().toLocaleString()
        };
        data.products.unshift(newProduct);
        saveData(data);
        return sendJson(res, 200, { success: true, product: newProduct });
      }

      // DELETE PRODUCT
      if (req.url === '/api/products/delete') {
        const sess = getSession(req);
        if (!sess) return sendJson(res, 401, { success: false, message: 'Login required.' });
        const data = loadData();
        data.products = data.products.filter(p => p.id !== parsed.id || (sess.role !== 'admin' && p.sellerEmail !== sess.email));
        saveData(data);
        return sendJson(res, 200, { success: true });
      }

      // CUSTOMER OTP & ORDERS
      if (req.url === '/api/send-otp') {
        const email = (parsed.email || '').trim().toLowerCase();
        const r = await sendOtp(email, 'Customer');
        return sendJson(res, 200, { success: r.ok, message: r.message });
      }
      if (req.url === '/api/verify-otp') {
        const email = (parsed.email || '').trim().toLowerCase();
        const c = verifyOtp(email, (parsed.otp || '').trim(), 'Customer');
        if (!c.ok) return sendJson(res, 400, { success: false, message: c.message });
        const data = loadData();
        if (!data.users.some(u => u.email === email)) {
          data.users.push({ email, lastLogin: new Date().toLocaleString() });
          saveData(data);
        }
        return sendJson(res, 200, { success: true, message: 'Login successful!' });
      }
      if (req.url === '/api/user-data') {
        const email = (parsed.email || '').trim().toLowerCase();
        const data = loadData();
        return sendJson(res, 200, { success: true, user: data.users.find(u => u.email === email) || null, orders: data.orders.filter(o => o.email === email) });
      }
      if (req.url === '/api/save-profile') {
        const email = (parsed.email || '').trim().toLowerCase();
        const data = loadData();
        const idx = data.users.findIndex(u => u.email === email);
        const rec = { ...(idx >= 0 ? data.users[idx] : {}), ...parsed.profile, email, updatedAt: new Date().toLocaleString() };
        if (idx >= 0) data.users[idx] = rec; else data.users.push(rec);
        saveData(data);
        return sendJson(res, 200, { success: true, user: rec });
      }
      if (req.url === '/api/place-order') {
        const order = parsed.order;
        const data = loadData();
        order.items = (order.items || []).map(i => {
          const prod = data.products.find(p => p.name === i.name || p.id === i.id);
          return { ...i, sellerEmail: i.sellerEmail || prod?.sellerEmail || '', image: i.image || prod?.image || '' };
        });
        data.orders.unshift(order);
        saveData(data);
        return sendJson(res, 200, { success: true, message: 'Order placed!' });
      }
    } catch (err) {
      return sendJson(res, 500, { success: false, message: err.message });
    }
    return;
  }

  res.writeHead(404);
  res.end('Not Found');
});

server.listen(PORT, () => {
  console.log(`Shop App:     http://localhost:${PORT}`);
  console.log(`Seller Panel: http://localhost:${PORT}/seller`);
  console.log(`Admin Panel:  http://localhost:${PORT}/admin`);
  console.log(`Admin Login:  ${ADMIN_EMAIL} | Password: ${ADMIN_PASS}`);
});
