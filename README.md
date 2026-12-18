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

Na serveru pokreni sa `NODE_ENV=production` iza HTTPS-a.
Podaci se čuvaju u `data/db.json`, slike u `uploads/` (oba su van gita).
