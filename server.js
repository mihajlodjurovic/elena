'use strict';
const express = require('express');
const session = require('express-session');
const helmet = require('helmet');
const multer = require('multer');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const path = require('path');
const { createStore } = require('./store');

const PORT = process.env.PORT || 3000;
const SESSION_MAX_AGE = 1000 * 60 * 60 * 8;
const newId = () => crypto.randomBytes(8).toString('hex');
const emptyDb = () => ({ admin: null, users: [], missions: [], secret: null });

/* ---------------- sesije u Redisu ---------------- */
class KvSessionStore extends session.Store {
  constructor(store) { super(); this.s = store; }
  get(sid, cb) { this.s.sessGet(sid).then((v) => cb(null, v ? JSON.parse(v) : null), cb); }
  set(sid, sess, cb = () => {}) {
    const ttl = Math.max(1, Math.ceil(((sess.cookie && sess.cookie.maxAge) || SESSION_MAX_AGE) / 1000));
    this.s.sessSet(sid, JSON.stringify(sess), ttl).then(() => cb(), cb);
  }
  destroy(sid, cb = () => {}) { this.s.sessDel(sid).then(() => cb(), cb); }
  touch(sid, sess, cb) { this.set(sid, sess, cb); }
}

/* ---------------- početna podešavanja (admin, tajna) ---------------- */
async function init(store) {
  const db = (await store.getDb()) || emptyDb();
  let changed = false;
  if (!db.secret) { db.secret = crypto.randomBytes(48).toString('hex'); changed = true; }

  const envPass = process.env.ADMIN_PASS;
  const username = process.env.ADMIN_USER || (db.admin && db.admin.username) || 'admin';
  const needAdmin = !db.admin ||
    (envPass && (db.admin.username !== username || !bcrypt.compareSync(envPass, db.admin.passHash)));
  if (needAdmin) {
    if (!envPass && store.kind === 'redis') throw new Error('Postavi ADMIN_PASS u Environment Variables na Vercelu.');
    const pass = envPass || crypto.randomBytes(9).toString('base64url');
    db.admin = { username, passHash: bcrypt.hashSync(pass, 12) };
    changed = true;
    if (!envPass) {
      await store.adminNote(`Admin korisnicko ime: ${username}\nAdmin lozinka: ${pass}\n`);
      console.log(`\n  Admin nalog napravljen -> ${username} / ${pass}\n  (sacuvano i u data/admin-lozinka.txt)\n`);
    }
  }
  if (changed) await store.setDb(db);

  return session({
    name: 'tajna.sid',
    secret: process.env.SESSION_SECRET || db.secret,
    store: store.kind === 'redis' ? new KvSessionStore(store) : undefined,
    resave: false,
    saveUninitialized: false,
    cookie: { httpOnly: true, sameSite: 'strict', secure: process.env.NODE_ENV === 'production', maxAge: SESSION_MAX_AGE },
  });
}

function createApp(store) {
/* ---------------- app ---------------- */
const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      styleSrc: ["'self'", 'https://fonts.googleapis.com'],
      fontSrc: ["'self'", 'https://fonts.gstatic.com'],
      imgSrc: ["'self'", 'data:', 'blob:'],
      scriptSrc: ["'self'"],
      formAction: ["'self'"],
      frameAncestors: ["'none'"],
    },
  },
}));
// Na Vercelu public/ služi CDN (express.static se tamo ignoriše), lokalno ovo.
app.use(express.static(path.join(__dirname, 'public'), { maxAge: '1h', index: false }));
app.use(express.urlencoded({ extended: false, limit: '50kb' }));

// init se radi jednom po instanci; ako padne (npr. Redis nedostupan), pokušava se opet
let readyP = null;
const ready = () => readyP || (readyP = init(store).catch((e) => { readyP = null; throw e; }));
app.use((req, res, next) => ready().then((mw) => mw(req, res, next), next));

// baza se učitava za svaki zahtev; izmene se snimaju pre redirect-a (vidi saveDb)
app.use((req, res, next) => {
  store.getDb().then((db) => {
    req.db = db || emptyDb();
    const redirect = res.redirect.bind(res);
    res.redirect = (...args) => {
      if (!req.dirty) return redirect(...args);
      req.dirty = false;
      store.setDb(req.db).then(() => redirect(...args), next);
    };
    next();
  }, next);
});
const saveDb = (req) => { req.dirty = true; };

/* ---------------- pomoćne ---------------- */
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const fmt = (iso) => iso ? new Date(iso).toLocaleString('sr-RS', { dateStyle: 'medium', timeStyle: 'short' }) : '';

function csrf(req) {
  if (!req.session.csrf) req.session.csrf = crypto.randomBytes(24).toString('hex');
  return req.session.csrf;
}
const csrfField = (req) => `<input type="hidden" name="_csrf" value="${csrf(req)}">`;
function checkCsrf(req, res, next) {
  const t = req.body && req.body._csrf;
  if (!t || !req.session.csrf || t.length !== req.session.csrf.length ||
      !crypto.timingSafeEqual(Buffer.from(t), Buffer.from(req.session.csrf))) {
    return res.status(403).send(page('Greška', `<div class="card center"><h2>Sesija je istekla</h2><p>Osveži stranicu i pokušaj ponovo.</p><a class="btn" href="javascript:history.back()">Nazad</a></div>`));
  }
  next();
}

// jednostavno ograničenje pokušaja prijave (u Redisu, da važi za sve instance)
function loginLimiter(req, res, next) {
  store.hit(req.ip + req.path, 15 * 60).then((n) => {
    if (n > 8) return res.status(429).send(page('Previše pokušaja', `<div class="card center"><h2>Previše pokušaja 🙈</h2><p>Sačekaj 15 minuta pa probaj ponovo.</p></div>`));
    next();
  }, next);
}
const resetLimiter = (req) => store.resetHits(req.ip + req.path).catch(() => {});

const requireAdmin = (req, res, next) => {
  if (req.session.role === 'admin') return next();
  if (req.method === 'GET') req.session.next = req.originalUrl; // posle prijave vrati se ovde
  res.redirect('/admin');
};
const requireUser = (req, res, next) => {
  if (req.session.role === 'user' && req.db.users.find((u) => u.id === req.session.uid)) return next();
  res.redirect('/user');
};

function regenerate(req, data, cb) {
  req.session.regenerate((err) => {
    if (err) return cb(err);
    Object.assign(req.session, data);
    cb();
  });
}

/* ---------------- upload ---------------- */
// Vercel prima zahteve do 4.5MB, zato je limit 4MB
const MAX_MB = 4;
const ALLOWED = { 'image/jpeg': '.jpg', 'image/png': '.png', 'image/webp': '.webp', 'image/gif': '.gif' };
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_MB * 1024 * 1024, files: 1, fields: 5 },
  fileFilter: (req, file, cb) => cb(null, !!ALLOWED[file.mimetype]),
});
function isRealImage(b) {
  if (!b || b.length < 12) return false;
  return (b[0] === 0xff && b[1] === 0xd8 && b[2] === 0xff) ||                       // jpg
    b.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])) || // png
    b.subarray(0, 4).toString() === 'GIF8' ||
    (b.subarray(0, 4).toString() === 'RIFF' && b.subarray(8, 12).toString() === 'WEBP');
}
const removeFile = (name) => { if (name) store.delPhoto(path.basename(name)).catch((e) => console.error(e)); };

/* ---------------- layout ---------------- */
function page(title, body, opts = {}) {
  return `<!DOCTYPE html><html lang="sr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>${esc(title)} · Tajne misije</title>
<link rel="preconnect" href="https://fonts.googleapis.com"><link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Playfair+Display:ital,wght@0,600;0,700;1,600&family=Quicksand:wght@400;500;600;700&display=swap" rel="stylesheet">
<link rel="stylesheet" href="/style.css">
</head><body class="${opts.bodyClass || ''}">
<div class="petals" aria-hidden="true"></div>
${opts.noHeader ? '' : `<header class="top"><a class="logo" href="/">🎀 <span>Tajne misije</span></a>${opts.nav || ''}</header>`}
<main class="${opts.wide ? 'wide' : ''}">${body}</main>
<script src="/app.js"></script>
</body></html>`;
}

const flash = (req) => { const f = req.session.flash; delete req.session.flash; return f ? `<div class="flash ${f.type}">${esc(f.msg)}</div>` : ''; };
const setFlash = (req, type, msg) => { req.session.flash = { type, msg }; };

function loginForm(req, action, heading, sub, error) {
  return `<div class="card login">
  <div class="seal">${action.startsWith('/admin') ? '👑' : '💌'}</div>
  <h1>${heading}</h1><p class="muted">${sub}</p>
  ${error ? `<div class="flash err">${esc(error)}</div>` : ''}
  <form method="post" action="${action}" autocomplete="on">${csrfField(req)}
    <label>Korisničko ime<input name="username" required maxlength="40" autocomplete="username" autofocus></label>
    <label>Šifra<input name="password" type="password" required maxlength="200" autocomplete="current-password"></label>
    <button class="btn full">Uđi ✨</button>
  </form></div>`;
}

/* ---------------- početna ---------------- */
app.get('/', (req, res) => {
  res.send(page('Dobrodošla', `<nav class="corner"><a class="btn ghost sm" href="/resenje">✨ Rešenja</a><a class="btn ghost sm" href="/admin">👑 Admin</a></nav>
  <section class="hero">
    <div class="seal big">💌</div>
    <h1>Tajne misije</h1>
    <p class="lead">Šapućemo zadatke, čuvamo tajne, slavimo uspehe.</p>
    <div class="row-center"><a class="btn" href="/user">Moja misija</a></div>
  </section>`, { noHeader: true }));
});

/* ================= KORISNIK ================= */
app.get('/user', (req, res) => {
  const user = req.session.role === 'user' && req.db.users.find((u) => u.id === req.session.uid);
  if (!user) return res.send(page('Prijava', loginForm(req, '/user/login', 'Prijavi se', 'Tvoja tajna misija te čeka 🤫')));

  const missions = req.db.missions.filter((m) => m.userId === user.id);
  const cards = missions.length ? missions.map((m) => {
    const s = m.submission;
    return `<article class="card mission ${s ? 'done' : ''}">
      <div class="mission-head"><h2>${esc(m.title)}</h2>${s ? '<span class="badge ok">REŠENO 💖</span>' : '<span class="badge">U toku</span>'}</div>
      ${m.note ? `<p class="muted">${esc(m.note)}</p>` : ''}
      ${s ? `<div class="proof">
          ${s.photo ? `<img src="/uploads/${esc(s.photo)}" alt="Dokaz">` : ''}
          <blockquote>${esc(s.text).replace(/\n/g, '<br>')}</blockquote>
          <p class="muted small">Predato: ${fmt(s.submittedAt)}</p>
        </div>
        <details><summary>Izmeni rešenje</summary>${submitForm(req, m)}</details>`
        : submitForm(req, m)}
    </article>`;
  }).join('') : `<div class="card center"><h2>Još nema misije 🌸</h2><p class="muted">Kada ti admin dodeli misiju, pojaviće se ovde.</p></div>`;

  res.send(page('Moja misija', `<div class="welcome"><h1>Zdravo, ${esc(user.username)} 💕</h1><p class="muted">Opiši kako si uradila misiju i priloži fotografiju kao dokaz.</p></div>
    ${flash(req)}${cards}`, { nav: logoutNav(req, '/user/logout') }));
});

function submitForm(req, m) {
  const s = m.submission;
  return `<form class="submit" method="post" action="/user/missions/${m.id}/submit?_csrf=${csrf(req)}" enctype="multipart/form-data">
    <label>Kako si uradila misiju?
      <textarea name="text" required maxlength="5000" rows="5" placeholder="Ispričaj nam sve... 🤭">${s ? esc(s.text) : ''}</textarea></label>
    <label class="file">
      <input type="file" name="photo" accept="image/jpeg,image/png,image/webp,image/gif" ${s && s.photo ? '' : 'required'} data-preview>
      <span class="file-ui">📸 <b>${s && s.photo ? 'Zameni fotografiju (opciono)' : 'Dodaj fotografiju dokaza'}</b><small>JPG, PNG, WEBP ili GIF · velike slike se same smanje (GIF do ${MAX_MB}MB)</small></span>
      <img class="preview" alt="" hidden>
    </label>
    <label class="check"><input type="checkbox" name="resolved" value="1" required ${s ? 'checked' : ''}> <span>REŠENO</span></label>
    <button class="btn full">Pošalji dokaz 💌</button>
  </form>`;
}

const logoutNav = (req, action) => `<form method="post" action="${action}" class="nav">${csrfField(req)}<button class="btn ghost sm">Odjavi se</button></form>`;

app.post('/user/login', loginLimiter, checkCsrf, (req, res) => {
  const { username = '', password = '' } = req.body;
  const user = req.db.users.find((u) => u.username.toLowerCase() === String(username).trim().toLowerCase());
  const ok = user && bcrypt.compareSync(String(password), user.passHash);
  if (!ok) return res.status(401).send(page('Prijava', loginForm(req, '/user/login', 'Prijavi se', 'Tvoja tajna misija te čeka 🤫', 'Pogrešno korisničko ime ili šifra.')));
  resetLimiter(req);
  regenerate(req, { role: 'user', uid: user.id }, () => res.redirect('/user'));
});
app.post('/user/logout', checkCsrf, (req, res) => req.session.destroy(() => res.redirect('/user')));

app.post('/user/missions/:id/submit', requireUser, (req, res, next) => {
  // CSRF iz query-ja jer je multipart (body se parsira tek u multeru)
  req.body = { _csrf: req.query._csrf };
  checkCsrf(req, res, next);
}, (req, res, next) => {
  const m = req.db.missions.find((x) => x.id === req.params.id && x.userId === req.session.uid);
  if (!m) return res.status(404).redirect('/user');
  upload.single('photo')(req, res, async (err) => {
    try {
      const fail = (msg) => { setFlash(req, 'err', msg); res.redirect('/user'); };
      if (err) return fail(err.code === 'LIMIT_FILE_SIZE' ? `Slika je prevelika (max ${MAX_MB}MB).` : 'Greška pri slanju slike.');
      const text = String(req.body.text || '').trim().slice(0, 5000);
      if (!text) return fail('Opiši kako si uradila misiju.');
      if (req.body.resolved !== '1') return fail('Označi polje REŠENO.');
      if (req.file && !isRealImage(req.file.buffer)) return fail('Fajl nije ispravna slika.');
      if (!req.file && !(m.submission && m.submission.photo)) return fail('Dodaj fotografiju kao dokaz.');
      let photo = m.submission && m.submission.photo;
      if (req.file) {
        const name = crypto.randomBytes(16).toString('hex') + ALLOWED[req.file.mimetype];
        await store.putPhoto(name, req.file.mimetype, req.file.buffer);
        removeFile(photo);
        photo = name;
      }
      m.submission = { text, photo, submittedAt: new Date().toISOString() };
      saveDb(req);
      setFlash(req, 'ok', 'Bravo! Misija je označena kao REŠENA 💖');
      res.redirect('/user');
    } catch (e) { next(e); }
  });
});

/* ---------------- slike (zaštićene) ---------------- */
app.get('/uploads/:file', (req, res, next) => {
  const file = path.basename(req.params.file);
  const m = req.db.missions.find((x) => x.submission && x.submission.photo === file);
  if (!m) return res.sendStatus(404);
  const allowed = req.session.role === 'admin' || (req.session.role === 'user' && req.session.uid === m.userId);
  if (!allowed) return res.sendStatus(403);
  store.getPhoto(file).then((p) => {
    if (!p) return res.sendStatus(404);
    res.set('Cache-Control', 'private, no-store');
    res.type(p.type).send(p.data);
  }, next);
});

/* ================= ADMIN ================= */
app.get('/admin', (req, res) => {
  if (req.session.role !== 'admin') return res.send(page('Admin prijava', loginForm(req, '/admin/login', 'Admin panel', 'Samo za kraljicu misija 👑')));
  const c = csrfField(req);
  const done = req.db.missions.filter((m) => m.submission);
  const userOpts = req.db.users.map((u) => `<option value="${u.id}">${esc(u.username)}</option>`).join('');

  const usersHtml = req.db.users.length ? req.db.users.map((u) => {
    const ms = req.db.missions.filter((m) => m.userId === u.id);
    return `<div class="user-row">
      <div class="user-main"><div class="avatar">${esc(u.username[0].toUpperCase())}</div>
        <div><b>${esc(u.username)}</b><div class="muted small">${ms.filter((m) => m.submission).length}/${ms.length} rešeno</div></div></div>
      <ul class="mlist">${ms.map((m) => `<li><span>${m.submission ? '💖' : '⏳'} ${esc(m.title)}</span>
        <span class="acts">${m.submission ? `<form method="post" action="/admin/missions/${m.id}/reset" data-confirm="Poništiti rešenje ove misije?">${c}<button class="link">poništi</button></form>` : ''}
        <form method="post" action="/admin/missions/${m.id}/delete" data-confirm="Obrisati misiju?">${c}<button class="link danger">obriši</button></form></span></li>`).join('') || '<li class="muted">Bez misija</li>'}</ul>
      <div class="user-acts">
        <form method="post" action="/admin/users/${u.id}/password" class="inline">${c}<input name="password" type="text" placeholder="nova šifra" minlength="4" maxlength="200" required><button class="btn ghost sm">Promeni šifru</button></form>
        <form method="post" action="/admin/users/${u.id}/delete" data-confirm="Obrisati korisnicu ${esc(u.username)} i sve njene misije?">${c}<button class="btn danger sm">Obriši</button></form>
      </div></div>`;
  }).join('') : '<p class="muted">Još nema korisnika.</p>';

  const hidden = !!req.db.hideSolutions;
  const solved = done.length ? `<div class="grid">${done.sort((a, b) => b.submission.submittedAt.localeCompare(a.submission.submittedAt)).map((m) => {
    const u = req.db.users.find((x) => x.id === m.userId);
    return `<div class="sol">${m.submission.photo ? `<img src="/uploads/${esc(m.submission.photo)}" alt="">` : ''}
      <div class="sol-body"><b>${esc(u ? u.username : '?')}</b> · <span class="muted">${esc(m.title)}</span>
      <p>${esc(m.submission.text).slice(0, 160)}${m.submission.text.length > 160 ? '…' : ''}</p>
      <span class="muted small">${fmt(m.submission.submittedAt)}</span></div></div>`;
  }).join('')}</div>` : '<p class="muted">Niko još nije rešio misiju.</p>';

  res.send(page('Admin', `
    <div class="welcome row-between"><div><h1>Admin panel 👑</h1><p class="muted">Nalozi, misije i rešenja na jednom mestu.</p></div>
      <a class="btn glow" href="/resenje" target="_blank" rel="noopener">✨ Prikaži rešenja</a></div>
    ${flash(req)}
    <div class="stats"><div><b>${req.db.users.length}</b><span>korisnica</span></div><div><b>${req.db.missions.length}</b><span>misija</span></div><div><b>${done.length}</b><span>rešeno</span></div></div>
    <div class="cols">
      <section class="card"><h2>Novi nalog</h2>
        <form method="post" action="/admin/users">${c}
          <label>Korisničko ime<input name="username" required maxlength="40" pattern="[A-Za-z0-9_.\\-čćšđžČĆŠĐŽ]+" title="Slova, brojevi, _ . -"></label>
          <label>Šifra<input name="password" type="text" required minlength="4" maxlength="200"></label>
          <label>Misija (opciono)<input name="mission" maxlength="200" placeholder="npr. Misija Ruža"></label>
          <button class="btn full">Napravi nalog</button></form></section>
      <section class="card"><h2>Nova misija</h2>
        ${req.db.users.length ? `<form method="post" action="/admin/missions">${c}
          <label>Za korisnicu<select name="userId" required>${userOpts}</select></label>
          <label>Naziv misije<input name="title" required maxlength="200"></label>
          <label>Napomena (opciono)<textarea name="note" maxlength="1000" rows="3"></textarea></label>
          <button class="btn full">Dodaj misiju</button></form>` : '<p class="muted">Prvo napravi nalog.</p>'}</section>
    </div>
    <section class="card"><h2>Korisnice i misije</h2>${usersHtml}</section>
    <section class="card" id="resenja"><div class="row-between"><h2>Ko je rešio</h2>
      <div class="btn-row">
        ${done.length ? `<form method="post" action="/admin/solutions/toggle">${c}<button class="btn ghost sm">${hidden ? '👁 Prikaži rešenja' : '🙈 Sakrij rešenja'}</button></form>` : ''}
        <a class="btn sm" href="/resenje" target="_blank" rel="noopener">Prezentacija ✨</a></div></div>
      ${hidden && done.length ? `<p class="muted">Rešenja su sakrivena (${done.length}). Klikni „Prikaži rešenja“ da ih vidiš.</p>` : solved}</section>
  `, { wide: true, nav: logoutNav(req, '/admin/logout') }));
});

app.post('/admin/login', loginLimiter, checkCsrf, (req, res) => {
  const { username = '', password = '' } = req.body;
  const ok = String(username).trim() === req.db.admin.username && bcrypt.compareSync(String(password), req.db.admin.passHash);
  if (!ok) return res.status(401).send(page('Admin prijava', loginForm(req, '/admin/login', 'Admin panel', 'Samo za kraljicu misija 👑', 'Pogrešni podaci.')));
  resetLimiter(req);
  const next = req.session.next === '/resenje' ? '/resenje' : '/admin';
  regenerate(req, { role: 'admin' }, () => res.redirect(next));
});
app.post('/admin/logout', checkCsrf, (req, res) => req.session.destroy(() => res.redirect('/admin')));

app.use('/admin', (req, res, next) => req.method === 'POST' ? requireAdmin(req, res, () => checkCsrf(req, res, next)) : next());

app.post('/admin/users', (req, res) => {
  const username = String(req.body.username || '').trim();
  const password = String(req.body.password || '');
  if (!/^[A-Za-z0-9_.\-čćšđžČĆŠĐŽ]{1,40}$/.test(username) || password.length < 4) { setFlash(req, 'err', 'Neispravno ime ili prekratka šifra (min 4).'); return res.redirect('/admin'); }
  if (req.db.users.some((u) => u.username.toLowerCase() === username.toLowerCase()) || username.toLowerCase() === req.db.admin.username.toLowerCase()) { setFlash(req, 'err', 'To korisničko ime već postoji.'); return res.redirect('/admin'); }
  const user = { id: newId(), username, passHash: bcrypt.hashSync(password, 12), createdAt: new Date().toISOString() };
  req.db.users.push(user);
  const title = String(req.body.mission || '').trim().slice(0, 200);
  if (title) req.db.missions.push({ id: newId(), userId: user.id, title, note: '', createdAt: new Date().toISOString(), submission: null });
  saveDb(req);
  setFlash(req, 'ok', `Nalog "${username}" je napravljen.`);
  res.redirect('/admin');
});
app.post('/admin/users/:id/password', (req, res) => {
  const u = req.db.users.find((x) => x.id === req.params.id);
  const password = String(req.body.password || '');
  if (u && password.length >= 4) { u.passHash = bcrypt.hashSync(password, 12); saveDb(req); setFlash(req, 'ok', `Šifra za "${u.username}" je promenjena.`); }
  else setFlash(req, 'err', 'Šifra mora imati bar 4 znaka.');
  res.redirect('/admin');
});
app.post('/admin/users/:id/delete', (req, res) => {
  const u = req.db.users.find((x) => x.id === req.params.id);
  if (u) {
    req.db.missions.filter((m) => m.userId === u.id).forEach((m) => m.submission && removeFile(m.submission.photo));
    req.db.missions = req.db.missions.filter((m) => m.userId !== u.id);
    req.db.users = req.db.users.filter((x) => x.id !== u.id);
    saveDb(req); setFlash(req, 'ok', `Korisnica "${u.username}" je obrisana.`);
  }
  res.redirect('/admin');
});
app.post('/admin/solutions/toggle', (req, res) => {
  req.db.hideSolutions = !req.db.hideSolutions;
  saveDb(req);
  res.redirect('/admin#resenja');
});
app.post('/admin/missions', (req, res) => {
  const u = req.db.users.find((x) => x.id === req.body.userId);
  const title = String(req.body.title || '').trim().slice(0, 200);
  if (!u || !title) { setFlash(req, 'err', 'Izaberi korisnicu i upiši naziv misije.'); return res.redirect('/admin'); }
  req.db.missions.push({ id: newId(), userId: u.id, title, note: String(req.body.note || '').trim().slice(0, 1000), createdAt: new Date().toISOString(), submission: null });
  saveDb(req); setFlash(req, 'ok', `Misija dodata za "${u.username}".`);
  res.redirect('/admin');
});
app.post('/admin/missions/:id/delete', (req, res) => {
  const m = req.db.missions.find((x) => x.id === req.params.id);
  if (m) { if (m.submission) removeFile(m.submission.photo); req.db.missions = req.db.missions.filter((x) => x !== m); saveDb(req); setFlash(req, 'ok', 'Misija obrisana.'); }
  res.redirect('/admin');
});
app.post('/admin/missions/:id/reset', (req, res) => {
  const m = req.db.missions.find((x) => x.id === req.params.id);
  if (m && m.submission) { removeFile(m.submission.photo); m.submission = null; saveDb(req); setFlash(req, 'ok', 'Rešenje poništeno.'); }
  res.redirect('/admin');
});

/* ================= REŠENJA (prezentacija) ================= */
app.get('/resenje', requireAdmin, (req, res) => {
  const items = req.db.missions.filter((m) => m.submission)
    .sort((a, b) => a.submission.submittedAt.localeCompare(b.submission.submittedAt))
    .map((m) => ({ m, u: req.db.users.find((x) => x.id === m.userId) }));
  if (!items.length) return res.send(page('Rešenja', `<div class="card center"><h1>Još nema rešenja 🌷</h1><p class="muted">Kad neko pošalje dokaz, pojaviće se ovde.</p><a class="btn" href="/admin">Nazad na panel</a></div>`));

  const slides = items.map(({ m, u }, i) => `<section class="slide" data-i="${i}">
      <div class="slide-photo">${m.submission.photo ? `<img src="/uploads/${esc(m.submission.photo)}" alt="Dokaz">` : ''}</div>
      <div class="slide-text">
        <div class="slide-num">${i + 1} / ${items.length}</div>
        <h2>${esc(u ? u.username : '?')}</h2>
        <h3>${esc(m.title)}</h3>
        <blockquote>${esc(m.submission.text).replace(/\n/g, '<br>')}</blockquote>
        <span class="badge ok">REŠENO 💖</span>
      </div></section>`).join('');

  res.send(page('Rešenja', `
    <div class="intro" id="intro"><div class="seal big">💝</div><h1>Rešenja misija</h1><p>${items.length} ${items.length === 1 ? 'rešenje' : 'rešenja'} · ${new Set(items.map((x) => x.m.userId)).size} korisnica</p></div>
    <div class="stage">${slides}</div>
    <div class="controls">
      <button class="btn ghost sm" data-act="prev" aria-label="Prethodno">‹</button>
      <button class="btn ghost sm" data-act="play" aria-label="Pauza">❚❚</button>
      <button class="btn ghost sm" data-act="next" aria-label="Sledeće">›</button>
      <button class="btn ghost sm" data-act="fs" aria-label="Ceo ekran">⛶</button>
      <a class="btn ghost sm" href="/admin">Panel</a>
    </div>
    <div class="progress"><span></span></div>`, { noHeader: true, bodyClass: 'show' }));
});

app.use((req, res) => res.status(404).send(page('Nema stranice', `<div class="card center"><h1>Ups 🙊</h1><p class="muted">Ova stranica ne postoji.</p><a class="btn" href="/">Početna</a></div>`)));
app.use((err, req, res, next) => { console.error(err); res.status(500).send(page('Greška', `<div class="card center"><h1>Nešto je pošlo naopako 💔</h1></div>`)); });
  return app;
}

const app = createApp(createStore());
module.exports = app;
module.exports.createApp = createApp;

if (require.main === module) app.listen(PORT, () => console.log(`Tajne misije rade na http://localhost:${PORT}`));
