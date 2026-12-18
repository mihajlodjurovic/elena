'use strict';
/*
 * Skladište podataka.
 * - Ako postoji REDIS_URL (ili KV_URL), sve ide u Redis: baza, slike, sesije i
 *   brojač pokušaja prijave. Tako app radi na Vercelu, gde je disk samo za čitanje.
 * - Inače se koristi lokalni disk (data/ i uploads/), kao ranije, za razvoj.
 */
const fs = require('fs');
const path = require('path');

const P = 'tm:'; // prefiks ključeva u Redisu

function redisStore(getClient) {
  return {
    kind: 'redis',
    async getDb() {
      const raw = await (await getClient()).get(P + 'db');
      return raw ? JSON.parse(raw) : null;
    },
    async setDb(db) { await (await getClient()).set(P + 'db', JSON.stringify(db)); },

    // slike se čuvaju kao base64 string zajedno sa tipom
    async getPhoto(name) {
      const raw = await (await getClient()).get(P + 'photo:' + name);
      if (!raw) return null;
      const { type, data } = JSON.parse(raw);
      return { type, data: Buffer.from(data, 'base64') };
    },
    async putPhoto(name, type, buf) {
      await (await getClient()).set(P + 'photo:' + name, JSON.stringify({ type, data: buf.toString('base64') }));
    },
    async delPhoto(name) { await (await getClient()).del(P + 'photo:' + name); },

    async sessGet(sid) { return (await getClient()).get(P + 'sess:' + sid); },
    async sessSet(sid, json, ttlSec) { await (await getClient()).setEx(P + 'sess:' + sid, ttlSec, json); },
    async sessDel(sid) { await (await getClient()).del(P + 'sess:' + sid); },

    // broji pokušaje u prozoru od windowSec sekundi
    async hit(key, windowSec) {
      const c = await getClient();
      const n = await c.incr(P + 'rl:' + key);
      if (n === 1) await c.expire(P + 'rl:' + key, windowSec);
      return n;
    },
    async resetHits(key) { await (await getClient()).del(P + 'rl:' + key); },

    async adminNote() {}, // na Vercelu nema fajla; lozinka se zadaje kroz ADMIN_PASS
  };
}

function connectRedis(url) {
  const { createClient } = require('redis');
  let clientP = null;
  let client = null;
  return () => {
    if (client && !client.isOpen) { clientP = null; client = null; } // veza pukla: napravi novu
    if (!clientP) {
      // posle nekoliko neuspešnih pokušaja vrati grešku umesto da zahtev visi
      const c = client = createClient({
        url,
        socket: {
          connectTimeout: 5000,
          reconnectStrategy: (n) => (n > 3 ? new Error('Redis nije dostupan') : Math.min(n * 200, 1000)),
        },
      });
      c.on('error', (e) => console.error('Redis greška:', e.message));
      clientP = c.connect().then(() => c).catch((e) => { clientP = null; throw e; });
    }
    return clientP;
  };
}

function fileStore(dataDir, uploadDir) {
  const dbFile = path.join(dataDir, 'db.json');
  const ensure = () => { fs.mkdirSync(dataDir, { recursive: true }); fs.mkdirSync(uploadDir, { recursive: true }); };
  const photoPath = (name) => path.join(uploadDir, path.basename(name));
  const TYPES = { '.jpg': 'image/jpeg', '.png': 'image/png', '.webp': 'image/webp', '.gif': 'image/gif' };
  const attempts = new Map();
  return {
    kind: 'file',
    async getDb() { ensure(); return fs.existsSync(dbFile) ? JSON.parse(fs.readFileSync(dbFile, 'utf8')) : null; },
    async setDb(db) {
      ensure();
      fs.writeFileSync(dbFile + '.tmp', JSON.stringify(db, null, 2));
      fs.renameSync(dbFile + '.tmp', dbFile);
    },
    async getPhoto(name) {
      const p = photoPath(name);
      if (!fs.existsSync(p)) return null;
      return { type: TYPES[path.extname(p)] || 'application/octet-stream', data: fs.readFileSync(p) };
    },
    async putPhoto(name, type, buf) { ensure(); fs.writeFileSync(photoPath(name), buf); },
    async delPhoto(name) { fs.rmSync(photoPath(name), { force: true }); },
    sessionStore: null, // lokalno ostaje podrazumevani MemoryStore
    async hit(key, windowSec) {
      const now = Date.now();
      const rec = attempts.get(key) || { n: 0, t: now };
      if (now - rec.t > windowSec * 1000) { rec.n = 0; rec.t = now; }
      rec.n++; attempts.set(key, rec);
      return rec.n;
    },
    async resetHits(key) { attempts.delete(key); },
    async adminNote(text) { ensure(); fs.writeFileSync(path.join(dataDir, 'admin-lozinka.txt'), text); },
  };
}

function createStore() {
  const url = process.env.REDIS_URL || process.env.KV_URL;
  if (url) return redisStore(connectRedis(url));
  if (process.env.VERCEL) throw new Error('Na Vercelu mora da postoji REDIS_URL (poveži Redis bazu u Storage tabu).');
  return fileStore(path.join(__dirname, 'data'), path.join(__dirname, 'uploads'));
}

module.exports = { createStore, redisStore, fileStore };
