// potvrda pre brisanja
document.querySelectorAll('form[data-confirm]').forEach((f) =>
  f.addEventListener('submit', (e) => { if (!confirm(f.dataset.confirm)) e.preventDefault(); }));

// pregled slike pre slanja
document.querySelectorAll('input[data-preview]').forEach((inp) =>
  inp.addEventListener('change', () => {
    const img = inp.parentElement.querySelector('.preview');
    if (inp.files[0]) { img.src = URL.createObjectURL(inp.files[0]); img.hidden = false; }
  }));

// smanjivanje velikih slika pre slanja: Vercel prima zahteve do 4.5MB,
// a manje slike štede mesto u Redisu (~300KB umesto nekoliko MB)
(function () {
  const MAX_SIDE = 1600, QUALITY = 0.85, SKIP_UNDER = 500 * 1024;

  const loadImage = (file) => new Promise((ok, fail) => {
    const img = new Image();
    img.onload = () => ok(img);
    img.onerror = fail;
    img.src = URL.createObjectURL(file);
  });

  async function shrink(file) {
    if (!/^image\/(jpeg|png|webp)$/.test(file.type)) return file; // GIF ostaje kakav jeste (animacija)
    const img = await loadImage(file);
    const w = img.naturalWidth, h = img.naturalHeight;
    const scale = Math.min(1, MAX_SIDE / Math.max(w, h));
    if (scale === 1 && file.size <= SKIP_UNDER) { URL.revokeObjectURL(img.src); return file; }
    const c = document.createElement('canvas');
    c.width = Math.round(w * scale); c.height = Math.round(h * scale);
    const ctx = c.getContext('2d');
    ctx.fillStyle = '#fff'; ctx.fillRect(0, 0, c.width, c.height); // providne PNG dobijaju belu pozadinu
    ctx.drawImage(img, 0, 0, c.width, c.height);
    URL.revokeObjectURL(img.src);
    const blob = await new Promise((ok) => c.toBlob(ok, 'image/jpeg', QUALITY));
    if (!blob || blob.size >= file.size) return file;
    return new File([blob], file.name.replace(/\.\w+$/, '') + '.jpg', { type: 'image/jpeg' });
  }

  document.querySelectorAll('form.submit').forEach((form) => form.addEventListener('submit', async (e) => {
    const inp = form.querySelector('input[type="file"]');
    if (!inp || !inp.files[0] || form.dataset.ready) return;
    e.preventDefault();
    const btn = form.querySelector('button');
    btn.disabled = true; btn.dataset.label = btn.textContent; btn.textContent = 'Pripremam sliku…';
    try {
      const f = await shrink(inp.files[0]);
      if (f !== inp.files[0]) { const dt = new DataTransfer(); dt.items.add(f); inp.files = dt.files; }
    } catch (_) { /* ako ne uspe, šalje se originalna slika */ }
    form.dataset.ready = '1';
    form.submit();
  }));

  // povratak strelicom "nazad" vraća dugme u normalno stanje
  window.addEventListener('pageshow', () => document.querySelectorAll('form.submit').forEach((form) => {
    delete form.dataset.ready;
    const btn = form.querySelector('button');
    if (btn && btn.dataset.label) { btn.disabled = false; btn.textContent = btn.dataset.label; }
  }));
})();

// prezentacija rešenja (/resenje)
(function () {
  const slides = [...document.querySelectorAll('.slide')];
  if (!slides.length) return;
  const DUR = 8000;
  const bar = document.querySelector('.progress span');
  const playBtn = document.querySelector('[data-act="play"]');
  let i = 0, playing = true, timer, start;

  function show(n) {
    slides[i].classList.remove('active');
    i = (n + slides.length) % slides.length;
    slides[i].classList.add('active');
    restart();
  }
  function restart() {
    clearTimeout(timer); start = Date.now();
    if (playing) timer = setTimeout(() => show(i + 1), DUR);
  }
  (function tick() {
    bar.style.width = playing ? Math.min(100, (Date.now() - start) / DUR * 100) + '%' : bar.style.width;
    requestAnimationFrame(tick);
  })();

  const actions = {
    prev: () => show(i - 1),
    next: () => show(i + 1),
    play: () => { playing = !playing; playBtn.textContent = playing ? '❚❚' : '▶'; restart(); },
    fs: () => document.fullscreenElement ? document.exitFullscreen() : document.documentElement.requestFullscreen(),
  };
  document.querySelectorAll('[data-act]').forEach((b) => b.addEventListener('click', () => actions[b.dataset.act]()));
  document.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowRight') actions.next();
    if (e.key === 'ArrowLeft') actions.prev();
    if (e.key === ' ') { e.preventDefault(); actions.play(); }
  });

  slides[0].classList.add('active');
  start = Date.now();
  setTimeout(() => { document.getElementById('intro').classList.add('hide'); restart(); }, 2200);
})();
