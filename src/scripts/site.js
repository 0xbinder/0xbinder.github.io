const root = document.documentElement;
const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;

// Theme toggle
document.getElementById('theme')?.addEventListener('click', () => {
  const next = root.dataset.theme === 'dark' ? 'light' : 'dark';
  root.dataset.theme = next;
  try { localStorage.setItem('theme', next); } catch {}
});

// Parallax, redaction wipe, reading progress
const layers = [...document.querySelectorAll('[data-speed]')];
const hero = document.querySelector('[data-hero]');
const redact = document.querySelector('[data-redact]');
const bar = document.getElementById('progress');
let ticking = false;
function frame() {
  const y = scrollY;
  if (!reduce) layers.forEach((l) => (l.style.transform = `translate3d(0,${y * l.dataset.speed}px,0)`));
  if (redact && hero && !redact.classList.contains('open')) {
    redact.style.setProperty('--p', reduce ? 0 : Math.max(0, 1 - y / (hero.offsetHeight * 0.3)));
  }
  if (bar) {
    const max = root.scrollHeight - innerHeight;
    bar.style.transform = `scaleX(${max > 0 ? Math.min(1, y / max) : 0})`;
  }
  ticking = false;
}
addEventListener('scroll', () => { if (!ticking) { ticking = true; requestAnimationFrame(frame); } }, { passive: true });
frame();
if (redact) {
  const open = (on) => { redact.classList.toggle('open', on); if (on) redact.style.setProperty('--p', 0); else frame(); };
  redact.addEventListener('pointerenter', () => open(true));
  redact.addEventListener('pointerleave', () => open(false));
}

// Post enhancements
const prose = document.querySelector('.prose');
if (prose) {
  // Copy buttons + language label
  prose.querySelectorAll('pre.astro-code').forEach((pre) => {
    const wrap = document.createElement('div');
    wrap.className = 'code';
    wrap.dataset.lang = pre.dataset.language && pre.dataset.language !== 'plaintext' ? pre.dataset.language : '';
    pre.replaceWith(wrap);
    const btn = document.createElement('button');
    btn.type = 'button'; btn.className = 'copy'; btn.textContent = 'Copy';
    btn.addEventListener('click', async () => {
      try { await navigator.clipboard.writeText(pre.innerText); btn.textContent = 'Copied'; } catch { btn.textContent = 'Failed'; }
      setTimeout(() => (btn.textContent = 'Copy'), 1500);
    });
    wrap.append(pre, btn);
  });

  // Flags stay blurred until clicked
  const FLAG = /[A-Za-z0-9_]{2,}\{[^}\s]{4,}\}/;
  prose.querySelectorAll('.astro-code .line, :not(pre) > code').forEach((el) => {
    if (!FLAG.test(el.textContent)) return;
    el.classList.add('flag');
    el.tabIndex = 0;
    el.title = 'Flag hidden. Click to reveal.';
    const show = () => { el.classList.add('shown'); el.removeAttribute('title'); };
    el.addEventListener('click', show);
    el.addEventListener('keydown', (e) => { if (e.key === 'Enter') show(); });
  });

  // Heading anchors
  prose.querySelectorAll('h2[id], h3[id]').forEach((h) => {
    const a = document.createElement('a');
    a.className = 'anchor'; a.href = `#${h.id}`; a.textContent = '#'; a.setAttribute('aria-label', 'Link to this section');
    h.append(a);
  });

  // Image lightbox
  const dlg = document.createElement('dialog');
  dlg.className = 'lightbox';
  dlg.innerHTML = '<img alt="" />';
  dlg.addEventListener('click', () => dlg.close());
  document.body.append(dlg);
  prose.querySelectorAll('img').forEach((img) => {
    img.style.cursor = 'zoom-in';
    img.addEventListener('click', () => {
      const big = dlg.querySelector('img');
      big.src = img.currentSrc || img.src; big.alt = img.alt;
      dlg.showModal();
    });
  });

  // Table of contents follows the reader
  const links = [...document.querySelectorAll('.toc a')];
  if (links.length) {
    const io = new IntersectionObserver((entries) => {
      entries.forEach((e) => {
        if (!e.isIntersecting) return;
        links.forEach((l) => l.removeAttribute('aria-current'));
        document.querySelector(`.toc a[href="#${e.target.id}"]`)?.setAttribute('aria-current', 'true');
      });
    }, { rootMargin: '-80px 0px -70% 0px' });
    prose.querySelectorAll('h2[id], h3[id]').forEach((h) => io.observe(h));
  }
}

// Phones: hide the header while scrolling down, bring it back on the way up
const hdr = document.querySelector('.bar');
let lastY = 0;
addEventListener('scroll', () => {
  const y = scrollY;
  if (hdr && innerWidth <= 760 && !document.body.classList.contains('menu-open')) {
    hdr.classList.toggle('hide', y > lastY && y > 120);
  }
  lastY = y;
}, { passive: true });

// Phones: hamburger opens the nav as a dropdown panel
const burger = document.getElementById('burger');
const menu = document.getElementById('menu');
const scrim = document.getElementById('scrim');
function setMenu(open) {
  document.body.classList.toggle('menu-open', open);
  burger?.setAttribute('aria-expanded', String(open));
  burger?.setAttribute('aria-label', open ? 'Close menu' : 'Open menu');
  if (open) hdr?.classList.remove('hide');
}
burger?.addEventListener('click', () => setMenu(!document.body.classList.contains('menu-open')));
scrim?.addEventListener('click', () => setMenu(false));
menu?.querySelectorAll('a').forEach((a) => a.addEventListener('click', () => setMenu(false)));
addEventListener('keydown', (e) => { if (e.key === 'Escape') setMenu(false); });
addEventListener('resize', () => { if (innerWidth > 760) setMenu(false); });
