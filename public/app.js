// potvrda pre brisanja
document.querySelectorAll('form[data-confirm]').forEach((f) =>
  f.addEventListener('submit', (e) => { if (!confirm(f.dataset.confirm)) e.preventDefault(); }));

// pregled slike pre slanja
document.querySelectorAll('input[data-preview]').forEach((inp) =>
  inp.addEventListener('change', () => {
    const img = inp.parentElement.querySelector('.preview');
    if (inp.files[0]) { img.src = URL.createObjectURL(inp.files[0]); img.hidden = false; }
  }));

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
