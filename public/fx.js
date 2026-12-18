/* NexGuard motion layer v3 (sits on top of app.js; touches no scan logic) */
(() => {
  'use strict';
  const RM = matchMedia('(prefers-reduced-motion: reduce)').matches;
  const $ = (s, r = document) => r.querySelector(s), $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const subs = []; let q = 0;
  const tick = () => { if (!q) q = requestAnimationFrame(() => { q = 0; subs.forEach(f => f()); }); };
  addEventListener('scroll', tick, { passive: true }); addEventListener('resize', tick);

  function carousel() {   // Information carousel: arrows, dots, keys, swipe and click also work
    const r = $('#fxCar'); if (!r) return;
    const cards = $$('.fx-card', r), dots = $$('.fx-dot'), cnt = $('#fxCnt'), N = cards.length; let a = 0, moved = false, sx = null, si = -1;
    const go = n => { a = (n + N) % N;
      cards.forEach((c, i) => { let o = i - a; if (o > N / 2) o -= N; if (o < -N / 2) o += N; c.style.setProperty('--o', o); c.style.setProperty('--a', Math.abs(o)); c.classList.toggle('on', o === 0); c.setAttribute('aria-hidden', o !== 0); });
      dots.forEach((d, i) => d.classList.toggle('on', i === a)); cnt.textContent = (a + 1) + ' of ' + N; };
    cards.forEach((c, i) => c.addEventListener('click', () => { if (!moved) go(i); }));
    dots.forEach((d, i) => d.addEventListener('click', () => go(i)));
    $('#fxPrev').addEventListener('click', () => go(a - 1)); $('#fxNext').addEventListener('click', () => go(a + 1));
    r.addEventListener('keydown', e => { if (e.key === 'ArrowLeft') go(a - 1); if (e.key === 'ArrowRight') go(a + 1); });
    r.addEventListener('pointerdown', e => { sx = e.clientX; moved = false; });
    r.addEventListener('pointerup', e => { if (sx === null) return; const d = e.clientX - sx; sx = null; if (Math.abs(d) > 50) { moved = true; go(a + (d < 0 ? 1 : -1)); } });
    go(0);
  }

  function wire() {   // glowing wire draws down the page and lights each step
    const s = $('#fxWire'); if (!s) return; const l = $('.fx-wire-l', s), st = $$('.fx-step', s);
    subs.push(() => { const r = l.getBoundingClientRect(), vh = innerHeight; if (r.height <= 0) return;
      l.style.setProperty('--wp', Math.min(1, Math.max(0, (vh * .6 - r.top) / r.height)).toFixed(3));
      st.forEach(e => e.classList.toggle('on', e.getBoundingClientRect().top < vh * .72)); });
  }

  function heroPause() {                               // stop the hero canvas while it is scrolled out of view
    const h = $('.home-hero'); if (!h || typeof heroVisual === 'undefined') return;
    new IntersectionObserver(e => { if (e[0].isIntersecting) { if ($('#page-home').classList.contains('active')) heroVisual.start(); } else heroVisual.stop(); }).observe(h);
  }

  function assistant() {                               // floating help chat (rule-based answers, no server needed)
    const isStatic = window.NEXGUARD_CAPABILITIES?.mode === 'static_demo';
    const KB = [
      [/apk|android/i, isStatic ? 'APK uploads are disabled in static demo mode (0 MB). Run NexGuard locally via start_nexguard.bat for static .apk inspection.' : 'Yes. Choose a real .apk file (not .xapk, .apkm or .zip). It is never installed; only package details and requested permissions are read.'],
      [/confirm|undetermined|inconclusive|unknown/i, '"Could not confirm" means no relevant detection check completed. Check the coverage panel for unavailable or skipped checks. Treat the item as untrusted.'],
      [/score|risk|level|low|medium|high|critical/i, 'The score runs 0 to 100: LOW up to 30, MEDIUM 31 to 60, HIGH 61 to 80, CRITICAL above 80. It is a warning signal, not proof.'],
      [/keep|store|saved|privacy|delete|upload/i, isStatic ? 'In static demo mode, no files, URLs, accounts, or complaints are uploaded to a server. Your draft tools stay in this browser.' : 'Uploaded files are scanned and then removed. Only scan metadata (name, SHA-256, verdict) stays in local SQLite so repeat checks are cached.'],
      [/100|guarantee|safe|sure/i, 'No scan can prove something is 100% safe. A result shows only what our checks found, so keep your antivirus on.'],
      [/how|work|check|engine|clam|yara/i, isStatic ? 'You are viewing static demo mode (uploads and live API scans disabled). Open ?preview for sample reports, draft scam reports locally, or run NexGuard locally via start_nexguard.bat.' : 'You submit a file, link, QR code, or APK. NexGuard runs available local static checks (structure, YARA rules, APK manifest) and optional opt-in URL or SHA-256 reputation checks, then reports per-check coverage and a LOW to CRITICAL risk level. Nothing is ever opened or run.']];
    const chips = [['How does it work?', 'how does it work'], ['What is the risk score?', 'risk score'], ['Can I scan an APK?', 'apk'], ['Why "Could not confirm"?', 'could not confirm']];
    const bot = document.createElement('button'); bot.className = 'fx-bot'; bot.type = 'button'; bot.setAttribute('aria-expanded', 'false');
    bot.innerHTML = '<i aria-hidden="true">✦</i><span><b>NexGuard Assistant</b><small>Ask a question</small></span>';
    const box = document.createElement('div'); box.className = 'fx-chat'; box.hidden = true; box.setAttribute('role', 'dialog'); box.setAttribute('aria-modal', 'true'); box.setAttribute('aria-label', 'NexGuard Assistant');
    box.innerHTML = '<div class="fx-ch-h"><span>NexGuard Assistant</span><button type="button" aria-label="Close">×</button></div><div class="fx-msgs" role="log" aria-live="polite"></div><div class="fx-q"></div><form class="fx-in"><input maxlength="200" placeholder="Type a question..." aria-label="Your question"><button>Send</button></form>';
    document.body.append(box, bot);
    const msgs = $('.fx-msgs', box), q = $('.fx-q', box), inp = $('input', box);
    const say = (t, u) => { const m = document.createElement('div'); m.className = 'fx-m' + (u ? ' u' : ''); m.textContent = t; msgs.append(m); msgs.scrollTop = msgs.scrollHeight; return m; };
    const ask = t => { say(t, true); const hit = KB.find(k => k[0].test(t)); setTimeout(() => say(hit ? hit[1] : 'I can help with how scans work, risk scores, APKs and results. Pick a question below, or use Contact support for anything else.'), 450); };
    chips.forEach(([l, v]) => { const b = document.createElement('button'); b.type = 'button'; b.textContent = l; b.onclick = () => ask(v); q.append(b); });
    const toggle = on => { box.hidden = !on; bot.setAttribute('aria-expanded', on); if (on) { if (!msgs.children.length) say('Hi! I answer quick questions about NexGuard. This is a simple help bot, not a security verdict.'); inp.focus(); } };
    bot.onclick = () => toggle(box.hidden); $('.fx-ch-h button', box).onclick = () => { toggle(false); bot.focus(); };
    box.addEventListener('keydown', e => { if (e.key === 'Escape') { toggle(false); bot.focus(); } });
    $('form', box).onsubmit = e => { e.preventDefault(); const t = inp.value.trim(); if (t) { inp.value = ''; ask(t); } };
  }

  function liquidNavMover() { // Liquid-glass bar spring mover + pointer spotlight (VengeanceUI + React Bits pattern)
    const nav = $('#nav');
    if (!nav) return;
    const mover = $('.nav-mover', nav);
    const links = $$('.nav-link', nav);
    if (!mover || !links.length) return;

    const isMobile = () => innerWidth <= 900;
    let curX = 0, curW = 0, velX = 0, velW = 0, targetX = 0, targetW = 0;
    let initialized = false, animId = 0, hoveredLink = null;

    const measure = el => {
      if (!el || isMobile()) return null;
      const nr = nav.getBoundingClientRect();
      const er = el.getBoundingClientRect();
      if (!nr.width || !er.width) return null;
      return { x: er.left - nr.left, w: er.width };
    };

    const activeTarget = () => hoveredLink || $('.nav-link.active', nav);

    const paint = (x, w) => {
      mover.style.transform = `translate3d(${x.toFixed(2)}px, 0, 0)`;
      mover.style.width = `${Math.max(0, w).toFixed(2)}px`;
    };

    const stepSpring = () => {
      animId = 0;
      const k = 0.24, damp = 0.72;
      velX = (velX + (targetX - curX) * k) * damp;
      velW = (velW + (targetW - curW) * k) * damp;
      curX += velX;
      curW += velW;
      paint(curX, curW);
      if (Math.abs(targetX - curX) > 0.2 || Math.abs(targetW - curW) > 0.2 || Math.abs(velX) > 0.05 || Math.abs(velW) > 0.05) {
        animId = requestAnimationFrame(stepSpring);
      } else {
        curX = targetX; curW = targetW; velX = 0; velW = 0;
        paint(curX, curW);
      }
    };

    const syncMover = (immediate = false) => {
      const box = measure(activeTarget());
      if (!box) {
        nav.classList.remove('has-mover');
        if (animId) { cancelAnimationFrame(animId); animId = 0; }
        return;
      }
      nav.classList.add('has-mover');
      targetX = box.x;
      targetW = box.w;
      if (immediate || !initialized || RM || matchMedia('(prefers-reduced-motion: reduce)').matches) {
        initialized = true;
        curX = targetX; curW = targetW; velX = 0; velW = 0;
        paint(curX, curW);
        return;
      }
      if (!animId) animId = requestAnimationFrame(stepSpring);
    };

    nav.addEventListener('pointerleave', () => {
      hoveredLink = null;
      syncMover(false);
    });
    links.forEach(link => {
      link.addEventListener('pointerenter', () => { hoveredLink = link; syncMover(false); });
      link.addEventListener('focus', () => {
        if (link.matches(':focus-visible')) { hoveredLink = link; syncMover(false); }
      });
      link.addEventListener('blur', () => {
        if (hoveredLink === link) { hoveredLink = null; syncMover(false); }
      });
      link.addEventListener('click', () => { hoveredLink = null; requestAnimationFrame(() => syncMover(false)); });
    });

    addEventListener('nexguard:nav', () => { hoveredLink = null; syncMover(false); });
    addEventListener('resize', () => syncMover(true), { passive: true });
    if (typeof ResizeObserver !== 'undefined') {
      new ResizeObserver(() => syncMover(true)).observe(nav);
    }
    if (document.fonts && document.fonts.ready) {
      document.fonts.ready.then(() => syncMover(true)).catch(() => { });
    }
    requestAnimationFrame(() => syncMover(true));
  }

  function ambientMotion() { // Continuous video-like background wave + telemetry mesh that accelerates during backend scans
    const host = $('.ambient') || document.body;
    if (!host || $('.fx-bg-canvas', host)) return;
    const cv = document.createElement('canvas');
    cv.className = 'fx-bg-canvas';
    cv.setAttribute('aria-hidden', 'true');
    host.prepend(cv);
    const ctx = cv.getContext('2d');
    if (!ctx) return;

    let w = 0, h = 0, nodes = [], packets = [], raf = 0, t0 = performance.now(), scanBoost = 0, scanning = document.body.classList.contains('scanning');
    let pal = { accent: '34, 197, 94', info: '125, 211, 252', muted: '154, 164, 186', light: false };

    const readPalette = () => {
      const css = getComputedStyle(document.body);
      pal = {
        accent: css.getPropertyValue('--accent-rgb').trim() || '34, 197, 94',
        info: css.getPropertyValue('--info-rgb').trim() || '125, 211, 252',
        muted: css.getPropertyValue('--muted-rgb').trim() || '154, 164, 186',
        light: document.body.classList.contains('theme-light')
      };
    };
    readPalette();

    const buildField = () => {
      const dpr = Math.min(window.devicePixelRatio || 1, 1.5);
      w = Math.max(320, window.innerWidth);
      h = Math.max(320, window.innerHeight);
      cv.width = Math.round(w * dpr);
      cv.height = Math.round(h * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

      const mobile = w < 720;
      const count = mobile ? 20 : 34;
      nodes = Array.from({ length: count }, (_, idx) => ({
        x: Math.random() * w,
        y: Math.random() * h,
        vx: (Math.random() - 0.5) * (mobile ? 12 : 18),
        vy: (Math.random() - 0.5) * (mobile ? 10 : 14),
        phase: idx * 0.618,
        accent: idx % 3 === 0
      }));
      packets = Array.from({ length: mobile ? 3 : 6 }, (_, i) => ({
        a: i % count,
        b: (i * 5 + 3) % count,
        p: Math.random()
      }));
    };

    const LOOP_SEC = 8; // seamless 8-second looping ambient motion cycle (5-10s range)
    const drawFrame = (t, dt) => {
      const targetBoost = scanning ? 1 : 0;
      scanBoost += (targetBoost - scanBoost) * Math.min(1, dt * 4.5);
      ctx.clearRect(0, 0, w, h);

      const cycle = (t % LOOP_SEC) / LOOP_SEC;
      const tau = cycle * Math.PI * 2;
      const speed = 1 + scanBoost * 1.45;
      const alphaScale = pal.light ? 0.65 : 1;

      // 1. Flowing cyber-aurora ribbons (seamless 8s video-like loop)
      for (let layer = 0; layer < 3; layer++) {
        const baseY = h * (0.28 + layer * 0.24);
        const amp = (26 + layer * 14) * (1 + scanBoost * 0.35);
        const freq = 0.0026 + layer * 0.0009;
        const drift = tau * (layer === 1 ? -1 : 1) + t * 0.28 * speed;
        const rgb = layer === 1 ? pal.info : pal.accent;

        ctx.beginPath();
        for (let x = 0; x <= w; x += 36) {
          const y = baseY
            + Math.sin(x * freq + drift + layer) * amp
            + Math.cos(x * freq * 0.55 - drift * 0.7) * (amp * 0.45);
          if (x === 0) ctx.moveTo(x, y);
          else ctx.lineTo(x, y);
        }
        ctx.strokeStyle = `rgba(${rgb}, ${(0.08 + scanBoost * 0.07) * alphaScale})`;
        ctx.lineWidth = 1.4 + scanBoost * 0.6;
        ctx.stroke();

        ctx.lineTo(w, h);
        ctx.lineTo(0, h);
        ctx.closePath();
        const grad = ctx.createLinearGradient(0, baseY - amp, 0, baseY + h * 0.28);
        grad.addColorStop(0, `rgba(${rgb}, ${(0.034 + scanBoost * 0.026) * alphaScale})`);
        grad.addColorStop(1, `rgba(${rgb}, 0)`);
        ctx.fillStyle = grad;
        ctx.fill();
      }

      // 2. Drifting security telemetry nodes & connecting vectors
      const maxDist = Math.min(210, Math.max(130, w * 0.22));
      for (let i = 0; i < nodes.length; i++) {
        const n = nodes[i];
        n.x += n.vx * dt * speed;
        n.y += n.vy * dt * speed;
        if (n.x < -20) n.x = w + 20;
        if (n.x > w + 20) n.x = -20;
        if (n.y < -20) n.y = h + 20;
        if (n.y > h + 20) n.y = -20;
      }

      ctx.lineWidth = 1;
      for (let i = 0; i < nodes.length; i++) {
        for (let j = i + 1; j < nodes.length; j++) {
          const dx = nodes[i].x - nodes[j].x;
          const dy = nodes[i].y - nodes[j].y;
          const d = Math.hypot(dx, dy);
          if (d < maxDist) {
            const fade = (1 - d / maxDist) * (0.11 + scanBoost * 0.09) * alphaScale;
            ctx.strokeStyle = `rgba(${nodes[i].accent ? pal.accent : pal.info}, ${fade.toFixed(3)})`;
            ctx.beginPath();
            ctx.moveTo(nodes[i].x, nodes[i].y);
            ctx.lineTo(nodes[j].x, nodes[j].y);
            ctx.stroke();
          }
        }
      }

      nodes.forEach(n => {
        const pulse = 0.45 + 0.35 * Math.sin(tau * 2 + n.phase);
        ctx.fillStyle = `rgba(${n.accent ? pal.accent : pal.muted}, ${(pulse * (0.35 + scanBoost * 0.25) * alphaScale).toFixed(3)})`;
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.accent ? 2.1 : 1.5, 0, Math.PI * 2);
        ctx.fill();
      });

      // 3. Travelling data packets
      packets.forEach(pkt => {
        pkt.p += dt * (0.38 + scanBoost * 0.65);
        if (pkt.p >= 1) {
          pkt.a = (pkt.b + 1) % nodes.length;
          pkt.b = (pkt.a + 3 + ((Math.random() * 5) | 0)) % nodes.length;
          pkt.p = 0;
        }
        const A = nodes[pkt.a], B = nodes[pkt.b];
        if (!A || !B) return;
        const px = A.x + (B.x - A.x) * pkt.p;
        const py = A.y + (B.y - A.y) * pkt.p;
        ctx.fillStyle = `rgba(${pal.accent}, ${(0.45 + scanBoost * 0.4) * alphaScale})`;
        ctx.beginPath();
        ctx.arc(px, py, 2 + scanBoost * 0.9, 0, Math.PI * 2);
        ctx.fill();
      });

      // 4. 8-second radar pulse ring + sweep beam across viewport
      const pulseR = cycle * Math.hypot(w, h) * 0.62;
      const pulseAlpha = Math.sin(cycle * Math.PI) * (0.045 + scanBoost * 0.08) * alphaScale;
      if (pulseAlpha > 0.002) {
        ctx.strokeStyle = `rgba(${pal.accent}, ${pulseAlpha.toFixed(3)})`;
        ctx.lineWidth = 1.6;
        ctx.beginPath();
        ctx.arc(w * 0.5, h * 0.46, pulseR, 0, Math.PI * 2);
        ctx.stroke();
      }

      const sweepCycle = scanning ? (t * 0.45) % 1 : cycle;
      const sweepX = (sweepCycle * 1.4 - 0.2) * w;
      const beamW = Math.max(120, w * 0.14);
      const beam = ctx.createLinearGradient(sweepX - beamW, 0, sweepX + beamW, 0);
      beam.addColorStop(0, `rgba(${pal.accent}, 0)`);
      beam.addColorStop(0.5, `rgba(${pal.info}, ${(0.04 + scanBoost * 0.07) * alphaScale})`);
      beam.addColorStop(1, `rgba(${pal.accent}, 0)`);
      ctx.fillStyle = beam;
      ctx.fillRect(sweepX - beamW, 0, beamW * 2, h);
    };

    let last = performance.now();
    const loop = now => {
      raf = 0;
      if (document.hidden) return;
      const dt = Math.min(0.05, Math.max(0.008, (now - last) / 1000));
      last = now;
      drawFrame((now - t0) / 1000, dt);
      raf = requestAnimationFrame(loop);
    };

    const startLoop = () => {
      if (RM || matchMedia('(prefers-reduced-motion: reduce)').matches) {
        drawFrame(1.2, 0.016);
        return;
      }
      if (!raf && !document.hidden) {
        last = performance.now();
        raf = requestAnimationFrame(loop);
      }
    };

    buildField();
    startLoop();

    addEventListener('resize', () => {
      buildField();
      if (RM) drawFrame(1.2, 0.016);
    }, { passive: true });
    document.addEventListener('visibilitychange', () => {
      if (document.hidden) {
        if (raf) { cancelAnimationFrame(raf); raf = 0; }
      } else {
        startLoop();
      }
    });
    window.addEventListener('nexguard:scan-state', e => {
      scanning = Boolean(e.detail?.active);
    });
    new MutationObserver(() => {
      readPalette();
      scanning = document.body.classList.contains('scanning');
      if (RM) drawFrame(1.2, 0.016);
    }).observe(document.body, { attributes: true, attributeFilter: ['class'] });
  }

  const start = () => { ambientMotion(); liquidNavMover(); carousel(); wire(); heroPause(); assistant(); subs.forEach(f => f()); };
  document.readyState === 'loading' ? document.addEventListener('DOMContentLoaded', start) : start();
})();
