# Tajne misije 🎀

Mala aplikacija za deljenje tajnih misija.

- `/user` – korisnica se prijavljuje, opisuje kako je uradila misiju, prilaže fotografiju i označava **REŠENO**
- `/admin` – jedini pravi naloge, dodaje misije i vidi ko je rešio
- `/resenje` – (samo admin) prezentacija svih rešenja: slika + tekst za svaku korisnicu

## Pokretanje

```
npm install
npm start
```

Pri prvom pokretanju pravi se admin nalog `admin`, a šifra se upisuje u `data/admin-lozinka.txt`.
Svoju šifru možeš zadati preko promenljive `ADMIN_PASS` (i `ADMIN_USER`), a port preko `PORT`.

Lokalno se podaci čuvaju u `data/db.json`, slike u `uploads/` (oba su van gita).
Ako je postavljen `REDIS_URL`, sve (baza, slike, sesije) ide u Redis umesto na disk.

## Deploy na Vercel

Vercel nema disk na koji se može pisati, pa app tamo koristi Redis.

1. U Vercel projektu: **Storage → Create Database → Redis** (npr. Upstash) i poveži ga sa projektom. To automatski dodaje `REDIS_URL`.
2. **Settings → Environment Variables**:
   - `ADMIN_PASS` – admin šifra (obavezno)
   - `ADMIN_USER` – admin korisničko ime (opciono, podrazumevano `admin`)
   - `SESSION_SECRET` – dugačak nasumičan string (preporučeno)
   - `NODE_ENV` = `production`
3. Redeploy.

Slike mogu biti najviše 4MB (Vercel prima zahteve do 4.5MB).
