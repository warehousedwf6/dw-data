// Vercel serverless function: create and manage dw-data logins.
// Only an active admin can call it. The service key is read from Vercel environment variables, never from the app.
const URL_ = process.env.SUPABASE_URL || 'https://elpneossqncuuweysbty.supabase.co';
const ANON = process.env.SUPABASE_ANON_KEY || 'sb_publishable_p46yQ50H_5NQ5rmQwBl_yQ_iWLAlqIs';
const SERVICE = process.env.SUPABASE_SERVICE_KEY;
const DOMAIN = 'dwcard.invalid';
const ROLES = ['admin', 'partial_admin', 'optometrist', 'staff'];

const fail = (status, message) => Object.assign(new Error(message), { status });
const hdr = (key, extra = {}) => ({ apikey: key, Authorization: 'Bearer ' + key, 'Content-Type': 'application/json', ...extra });

async function rest(path, opts = {}) {
  const r = await fetch(URL_ + '/rest/v1/' + path, { ...opts, headers: { ...hdr(SERVICE), ...(opts.headers || {}) } });
  const t = await r.text();
  if (!r.ok) throw fail(500, t || r.statusText);
  return t ? JSON.parse(t) : null;
}

async function authAdmin(path, method, body) {
  const r = await fetch(URL_ + '/auth/v1/admin/' + path, { method, headers: hdr(SERVICE), body: body ? JSON.stringify(body) : undefined });
  const t = await r.text();
  const j = t ? JSON.parse(t) : {};
  if (!r.ok) throw fail(400, j.msg || j.error_description || j.message || 'Login service error');
  return j;
}

// Finds an existing login by email (the admin API lists users page by page)
async function findAuthUser(email) {
  for (let page = 1; page <= 50; page++) {
    const r = await fetch(URL_ + '/auth/v1/admin/users?page=' + page + '&per_page=200', { headers: hdr(SERVICE) });
    const j = await r.json();
    const list = j.users || [];
    const hit = list.find(u => (u.email || '').toLowerCase() === email.toLowerCase());
    if (hit) return hit;
    if (list.length < 200) break;
  }
  return null;
}

async function requireAdmin(req) {
  const tok = String(req.headers.authorization || '').replace(/^Bearer /, '');
  if (!tok) throw fail(401, 'Sign in first');
  const r = await fetch(URL_ + '/auth/v1/user', { headers: { apikey: ANON, Authorization: 'Bearer ' + tok } });
  if (!r.ok) throw fail(401, 'Your session has expired. Sign in again.');
  const u = await r.json();
  const rows = await rest('user_access?user_id=eq.' + u.id + '&select=role,is_active');
  if (!rows[0] || !rows[0].is_active || rows[0].role !== 'admin') throw fail(403, 'Only an active admin can manage logins');
  return u;
}

function cleanMobile(v) {
  const d = String(v || '').replace(/\D/g, '');
  if (d.length === 12 && d.startsWith('92')) return '0' + d.slice(2);
  if (d.length === 10 && d.startsWith('3')) return '0' + d;
  return d;
}

async function userIdFor(mobile) {
  const rows = await rest('user_access?mobile=eq.' + mobile + '&select=user_id');
  if (!rows[0]) throw fail(404, 'No login found for ' + mobile);
  return rows[0].user_id;
}

const actions = {
  async create(b) {
    const mobile = cleanMobile(b.mobile);
    if (!/^03\d{9}$/.test(mobile)) throw fail(400, 'Enter a valid mobile number, for example 03001234567');
    if (!b.name || !String(b.name).trim()) throw fail(400, 'Enter the full name');
    if (!ROLES.includes(b.role)) throw fail(400, 'Choose a role');
    if (!b.password || String(b.password).length < 8) throw fail(400, 'Password must be at least 8 characters');

    let optometristId = null;
    if (b.role === 'optometrist') {
      const o = await rest('optometrists?name=eq.' + encodeURIComponent(b.optometrist || '') + '&select=id');
      if (!o[0]) throw fail(400, 'Optometrist not found in the list');
      optometristId = o[0].id;
    }

    const email = mobile + '@' + DOMAIN;
    let user = await findAuthUser(email);
    const created = !user;
    if (user) {
      // A login already exists (for example, one made earlier in the dashboard): attach the access record and set the password
      const access = await rest('user_access?user_id=eq.' + user.id + '&select=user_id');
      if (access.length) throw fail(400, 'This mobile number already has an access record. Use the Logins list to change it.');
      await authAdmin('users/' + user.id, 'PUT', { password: b.password, email_confirm: true });
    } else {
      user = await authAdmin('users', 'POST', { email, password: b.password, email_confirm: true });
    }

    try {
      await rest('user_access', { method: 'POST', headers: { Prefer: 'return=minimal' }, body: JSON.stringify({
        user_id: user.id, full_name: String(b.name).trim(), role: b.role, optometrist_id: optometristId,
        data_access: false, mobile, is_active: true }) });

      if (b.role === 'admin') {
        const all = await rest('modules?select=code');
        await rest('user_modules', { method: 'POST', headers: { Prefer: 'return=minimal' },
          body: JSON.stringify(all.map(m => ({ user_id: user.id, module_code: m.code }))) });
      } else if (b.role === 'partial_admin') {
        const mods = Array.isArray(b.modules) ? b.modules : [];
        if (mods.length) await rest('user_modules', { method: 'POST', headers: { Prefer: 'return=minimal' },
          body: JSON.stringify(mods.map(c => ({ user_id: user.id, module_code: c }))) });
        const brs = (Array.isArray(b.branches) ? b.branches : []).map(Number);
        if (brs.length) await rest('user_branches', { method: 'POST', headers: { Prefer: 'return=minimal' },
          body: JSON.stringify(brs.map(id => ({ user_id: user.id, branch_id: id }))) });
      }
      // optometrist and staff receive the full module set from the database trigger
    } catch (e) {
      // only remove a login this call created; never delete a login that already existed
      if (created) await authAdmin('users/' + user.id, 'DELETE').catch(() => {});
      throw e;
    }
    return { mobile, password: b.password };
  },

  async list() {
    const users = await rest('user_access?select=full_name,role,mobile,is_active&order=full_name');
    return { users };
  },

  async set_password(b) {
    if (!b.password || String(b.password).length < 8) throw fail(400, 'Password must be at least 8 characters');
    const id = await userIdFor(cleanMobile(b.mobile));
    await authAdmin('users/' + id, 'PUT', { password: b.password });
    return { ok: true };
  },

  async set_active(b) {
    const mobile = cleanMobile(b.mobile);
    const id = await userIdFor(mobile);
    await rest('user_access?mobile=eq.' + mobile, { method: 'PATCH', headers: { Prefer: 'return=minimal' },
      body: JSON.stringify({ is_active: !!b.active }) });
    await authAdmin('users/' + id, 'PUT', { ban_duration: b.active ? 'none' : '876000h' });
    return { ok: true };
  },
};

module.exports = async (req, res) => {
  try {
    if (!SERVICE) throw fail(500, 'Server key is not set. Add SUPABASE_SERVICE_KEY in Vercel environment variables.');
    if (req.method !== 'POST') throw fail(405, 'POST only');
    await requireAdmin(req);
    const b = typeof req.body === 'string' ? JSON.parse(req.body || '{}') : (req.body || {});
    const fn = actions[b.action];
    if (!fn) throw fail(400, 'Unknown action');
    res.status(200).json(await fn(b));
  } catch (e) {
    res.status(e.status || 500).json({ error: e.message });
  }
};
