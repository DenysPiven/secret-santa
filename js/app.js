(() => {
  'use strict';

  const app = document.getElementById('app');
  const MAX_PEOPLE = 30;
  const SVG_NS = 'http://www.w3.org/2000/svg';
  const STRINGS = window.SS_STRINGS;

  // ---------- DOM helpers ----------

  function h(tag, attrs, ...children) {
    const el = document.createElement(tag);
    for (const [key, value] of Object.entries(attrs || {})) {
      if (value === false || value == null) continue;
      if (key === 'class') el.className = value;
      else if (key.startsWith('on')) el.addEventListener(key.slice(2), value);
      else if (value === true) el.setAttribute(key, '');
      else el.setAttribute(key, value);
    }
    for (const child of children.flat()) {
      if (child == null || child === false) continue;
      el.append(child.nodeType ? child : document.createTextNode(String(child)));
    }
    return el;
  }

  function s(tag, attrs) {
    const el = document.createElementNS(SVG_NS, tag);
    for (const [key, value] of Object.entries(attrs || {})) el.setAttribute(key, value);
    return el;
  }

  function show(...nodes) {
    app.replaceChildren(...nodes.flat().filter(Boolean));
    if (!keepScroll) window.scrollTo(0, 0);
    keepScroll = false;
  }

  let keepScroll = false;

  // ---------- Storage ----------

  const store = {
    get(key, fallback) {
      try {
        const raw = localStorage.getItem('ss.' + key);
        return raw == null ? fallback : JSON.parse(raw);
      } catch {
        return fallback;
      }
    },
    set(key, value) {
      try {
        localStorage.setItem('ss.' + key, JSON.stringify(value));
      } catch {
        /* storage unavailable: the app still works for this page load */
      }
    },
  };

  // ---------- Language ----------

  let lang = 'en';
  // What to re-run when the language changes; views that hold unsaved state override it.
  let refresh = () => route();

  function browserLang() {
    const langs = navigator.languages && navigator.languages.length ? navigator.languages : [navigator.language || 'en'];
    return langs.some((x) => /^uk\b/i.test(x)) ? 'uk' : 'en';
  }

  function pickLang(roomLang) {
    const chosen = store.get('lang', null);
    if (STRINGS[chosen]) return chosen;
    if (STRINGS[roomLang]) return roomLang;
    return browserLang();
  }

  function plural(n, forms) {
    if (lang === 'uk') {
      const d = n % 10;
      const dd = n % 100;
      if (d === 1 && dd !== 11) return forms[0];
      if (d >= 2 && d <= 4 && (dd < 12 || dd > 14)) return forms[1];
      return forms[2];
    }
    return n === 1 ? forms[0] : forms[1];
  }

  function t(key, vars) {
    let text = STRINGS[lang][key] ?? STRINGS.en[key] ?? key;
    if (Array.isArray(text)) text = plural(vars.n, text);
    return text.replace(/\{(\w+)\}/g, (_, name) => (vars && name in vars ? vars[name] : ''));
  }

  function renderChrome() {
    document.documentElement.lang = lang;
    document.title = t('brand');
    document.querySelector('.brand span').textContent = t('brand');
    document.querySelector('.foot').textContent = t('foot');
    const slot = document.getElementById('lang');
    slot.setAttribute('aria-label', t('langLabel'));
    slot.replaceChildren(...[['uk', 'UA'], ['en', 'EN']].map(([code, label]) =>
      h('button', {
        type: 'button',
        'aria-pressed': String(code === lang),
        onclick: () => {
          if (code === lang) return;
          store.set('lang', code);
          lang = code;
          renderChrome();
          keepScroll = true;
          refresh();
        },
      }, label)));
  }

  // ---------- Encoding and crypto ----------

  const utf8 = new TextEncoder();
  const fromUtf8 = new TextDecoder();

  function toB64(bytes) {
    let bin = '';
    for (const b of bytes) bin += String.fromCharCode(b);
    return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  }

  function fromB64(text) {
    const bin = atob(text.replace(/-/g, '+').replace(/_/g, '/'));
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes;
  }

  function randomBytes(n) {
    return crypto.getRandomValues(new Uint8Array(n));
  }

  function randomInt(max) {
    const limit = Math.floor(0x100000000 / max) * max;
    const buf = new Uint32Array(1);
    do crypto.getRandomValues(buf);
    while (buf[0] >= limit);
    return buf[0] % max;
  }

  async function aesKey(raw) {
    return crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
  }

  async function unseal(rawKey, sealed) {
    const plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: sealed.slice(0, 12) },
      await aesKey(rawKey),
      sealed.slice(12),
    );
    return new Uint8Array(plain);
  }

  function unpackPick(plain) {
    const wish = plain.length >= 2 ? fromUtf8.decode(plain.slice(2, 2 + plain[1])) : '';
    return { recipient: plain[0], wish };
  }

  // ---------- Room links ----------
  //
  // A link carries the public room details. A private link adds that person's pick, the
  // reveal link adds the whole draw. Picks are only masked, not encrypted: whoever holds a
  // link is meant to read it, and nobody else's pick is inside it.

  function mask(id, tag, bytes) {
    let x = 2166136261;
    for (const ch of id + tag) x = Math.imul(x ^ ch.codePointAt(0), 16777619) >>> 0;
    x = x || 1;
    return Uint8Array.from(bytes, (b) => {
      x ^= x << 13;
      x >>>= 0;
      x ^= x >>> 17;
      x ^= x << 5;
      x >>>= 0;
      return b ^ (x & 255);
    });
  }

  function encodeRoom(info) {
    const fields = [
      '2', info.i, info.l, info.t, info.b, info.d, info.m,
      info.u ? info.u.toString(36) : '', info.x, ...info.n,
    ];
    return toB64(utf8.encode(fields.map((f) => String(f || '').replace(/\n/g, ' ')).join('\n')));
  }

  function decodeCompact(text) {
    const fields = fromUtf8.decode(fromB64(text)).split('\n');
    const [version, i, l, title, b, d, m, u, x, ...n] = fields;
    if (version !== '2' || !i || n.length < 2 || n.length > MAX_PEOPLE || n.some((name) => !name)) {
      throw new Error('Bad room');
    }
    const room = { i, l, t: title, b, d, m, n, u: x && u ? parseInt(u, 36) || 0 : 0, link: 's=' + text };
    const unmaskAll = (token) => {
      const perm = Array.from(mask(i, 'k', fromB64(token)));
      if (!validPerm(perm, n.length)) throw new Error('Bad draw');
      return perm;
    };
    room.pickGiver = (token) => {
      const pair = mask(i, 'p', fromB64(token));
      return pair.length === 2 && pair[0] < n.length ? pair[0] : -1;
    };
    room.loadPick = async (token) => {
      const [giver, recipient] = mask(i, 'p', fromB64(token));
      if (!(recipient < n.length) || recipient === giver) throw new Error('Bad pick');
      return { recipient, wish: '' };
    };
    room.loadAll = async (token) => unmaskAll(token);
    room.loadTimed = async () => unmaskAll(x);
    return room;
  }

  // Links made by the first version: AES-GCM ciphertexts in the room, keys in the links.
  function decodeLegacy(text) {
    const room = JSON.parse(fromUtf8.decode(fromB64(text)));
    const ok =
      room && room.v === 1 && typeof room.i === 'string' && Array.isArray(room.n) &&
      Array.isArray(room.c) && room.n.length === room.c.length && room.n.length >= 2 &&
      room.n.length <= MAX_PEOPLE && room.n.every((x) => typeof x === 'string') &&
      typeof room.a === 'string';
    if (!ok) throw new Error('Bad room');
    for (const key of ['t', 'b', 'd', 'm', 'l', 'k']) {
      if (typeof room[key] !== 'string') room[key] = '';
    }
    if (!Number.isFinite(room.u) || !room.k) room.u = 0;
    const n = room.n.length;
    const openAll = async (key) => {
      const perm = Array.from(await unseal(fromB64(key), fromB64(room.a)));
      if (!validPerm(perm, n)) throw new Error('Bad draw');
      return perm;
    };
    room.link = 'r=' + text;
    room.pickGiver = (token) => {
      const giver = Number(token.split('.')[0]);
      return Number.isInteger(giver) && giver >= 0 && giver < n && token.includes('.') ? giver : -1;
    };
    room.loadPick = async (token) => {
      const [indexText, keyText] = token.split('.');
      const giver = Number(indexText);
      const pick = unpackPick(await unseal(fromB64(keyText), fromB64(room.c[giver])));
      if (!(pick.recipient < n) || pick.recipient === giver) throw new Error('Bad pick');
      return pick;
    };
    room.loadAll = openAll;
    room.loadTimed = () => openAll(room.k);
    return room;
  }

  function decodeRoom(params) {
    try {
      if (params.has('s')) return decodeCompact(params.get('s'));
      if (params.has('r')) return decodeLegacy(params.get('r'));
    } catch {
      /* fall through */
    }
    return null;
  }

  function validPerm(perm, n) {
    if (!Array.isArray(perm) || perm.length !== n) return false;
    const seen = new Set(perm);
    return seen.size === n && perm.every((r, g) => Number.isInteger(r) && r >= 0 && r < n && r !== g);
  }

  // ---------- Draw ----------

  function drawNames(n, forbidden, noMutual) {
    const allowed = (g, r) => g !== r && !forbidden.has(g + '>' + r);
    const valid = (perm) =>
      perm.every((r, g) => allowed(g, r) && !(noMutual && perm[r] === g));

    // Rejection sampling keeps the result uniform over all valid draws.
    for (let attempt = 0; attempt < 20000; attempt++) {
      const perm = Array.from({ length: n }, (_, i) => i);
      for (let i = n - 1; i > 0; i--) {
        const j = randomInt(i + 1);
        [perm[i], perm[j]] = [perm[j], perm[i]];
      }
      if (valid(perm)) return perm;
    }

    // Tight rule sets: randomized backtracking finds a draw if one exists.
    const perm = new Array(n).fill(-1);
    const used = new Array(n).fill(false);
    let budget = 2000000;
    const place = (g) => {
      if (g === n) return true;
      const options = [];
      for (let r = 0; r < n; r++) {
        if (!used[r] && allowed(g, r) && !(noMutual && perm[r] === g)) options.push(r);
      }
      while (options.length) {
        if (--budget < 0) return false;
        const r = options.splice(randomInt(options.length), 1)[0];
        perm[g] = r;
        used[r] = true;
        if (place(g + 1)) return true;
        perm[g] = -1;
        used[r] = false;
      }
      return false;
    };
    return place(0) ? perm : null;
  }

  // ---------- Links ----------

  function baseUrl() {
    return location.origin + location.pathname;
  }

  function createRoom(setup) {
    const { names } = setup;
    const forbidden = new Set(setup.rules.map((r) => r.g + '>' + r.r));
    const perm = drawNames(names.length, forbidden, setup.noMutual);
    if (!perm) return null;

    const id = toB64(randomBytes(5));
    const allToken = toB64(mask(id, 'k', perm));
    // The whole draw travels masked in every link; the page holds it back until the reveal time.
    const revealAt = Math.floor(new Date(setup.reveal).getTime() / 1000);
    const timed = Number.isFinite(revealAt);
    const roomUrl = baseUrl() + '#s=' + encodeRoom({
      i: id,
      l: lang,
      t: setup.title,
      b: setup.budget,
      d: setup.date,
      m: setup.note,
      u: timed ? revealAt : 0,
      x: timed ? allToken : '',
      n: names,
    });

    return {
      id,
      title: setup.title,
      created: Date.now(),
      setup,
      room: roomUrl,
      personal: names.map((name, giver) => ({
        name,
        url: roomUrl + '&p=' + toB64(mask(id, 'p', [giver, perm[giver]])),
      })),
      reveal: roomUrl + '&k=' + allToken,
    };
  }

  async function copyText(text) {
    try {
      await navigator.clipboard.writeText(text);
    } catch {
      const area = h('textarea', { style: 'position:fixed;opacity:0' });
      area.value = text;
      document.body.append(area);
      area.select();
      document.execCommand('copy');
      area.remove();
    }
  }

  // Puts a message on the clipboard twice: as rich text with the link folded into the words,
  // and as plain text with the full address for apps that do not paste formatting.
  async function copyRich(html, plain) {
    try {
      await navigator.clipboard.write([new ClipboardItem({
        'text/html': new Blob([html], { type: 'text/html' }),
        'text/plain': new Blob([plain], { type: 'text/plain' }),
      })]);
    } catch {
      await copyText(plain);
    }
  }

  function escapeHtml(text) {
    return text.replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  }

  function copyButton(label, text, extraClass, onCopied, html) {
    const button = h('button', {
      class: 'btn sm ' + (extraClass || 'ghost'),
      type: 'button',
      onclick: async () => {
        if (html) await copyRich(html, text);
        else await copyText(text);
        if (onCopied) onCopied();
        button.textContent = t('copied');
        setTimeout(() => (button.textContent = label), 1400);
      },
    }, label);
    return button;
  }

  // ---------- Room details ----------

  function daysUntil(isoDate) {
    const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(isoDate || '');
    if (!match) return null;
    const target = new Date(+match[1], +match[2] - 1, +match[3]);
    if (Number.isNaN(target.getTime())) return null;
    const now = new Date();
    const today = new Date(now.getFullYear(), now.getMonth(), now.getDate());
    return { target, days: Math.round((target - today) / 86400000) };
  }

  function roomMeta(room) {
    const locale = lang === 'uk' ? 'uk-UA' : 'en-GB';
    const parts = [];
    if (room.b) parts.push(t('budgetIs', { x: room.b }));
    let days = null;
    if (room.u) {
      const at = new Date(room.u * 1000);
      parts.push(t('opensAt', {
        when: at.toLocaleString(locale, { day: 'numeric', month: 'long', hour: '2-digit', minute: '2-digit' }),
      }));
      days = daysUntil([at.getFullYear(), at.getMonth() + 1, at.getDate()]
        .map((x) => String(x).padStart(2, '0')).join('-')).days;
    } else if (daysUntil(room.d)) {
      // Rooms made before the single reveal time carry only an exchange date.
      const when = daysUntil(room.d);
      parts.push(when.target.toLocaleDateString(locale, { day: 'numeric', month: 'long', year: 'numeric' }));
      days = when.days;
    }
    if (days === 0) parts.push(t('today'));
    else if (days > 0) parts.push(t('daysLeft', { n: days }));
    return [
      parts.length > 0 && h('p', { class: 'meta' }, parts.join(' · ').replace(/^./, (c) => c.toUpperCase())),
      room.m && h('p', { class: 'note' }, room.m),
    ];
  }

  function roomHeader(room, eyebrow) {
    return h('section', {},
      h('div', { class: 'eyebrow' }, eyebrow),
      h('h2', {}, room.t || t('brand')),
      roomMeta(room),
    );
  }

  // ---------- Graph ----------

  function shorten(name, max) {
    const chars = Array.from(name);
    return chars.length > max ? chars.slice(0, max - 1).join('') + '…' : name;
  }

  function graph(names, perm, decor) {
    const n = names.length;
    const size = 800;
    const center = size / 2;
    const ringR = decor ? 300 : 205;
    const nodeR = decor ? 10 : n > 12 ? 10 : 15;
    const svg = s('svg', { viewBox: `0 0 ${size} ${size}` });
    if (decor) {
      svg.classList.add('decor');
    } else {
      svg.setAttribute('role', 'img');
      svg.setAttribute('aria-label', t(perm ? 'graphFull' : 'graphEmpty'));
    }

    const defs = s('defs');
    for (let c = 0; c < 3; c++) {
      const marker = s('marker', {
        id: 'tip' + c + (decor ? 'd' : ''),
        viewBox: '0 0 10 10',
        refX: 8,
        refY: 5,
        markerWidth: 5,
        markerHeight: 5,
        orient: 'auto-start-reverse',
      });
      const tip = s('path', { d: 'M0 0 L10 5 L0 10 Z' });
      tip.setAttribute('class', 'c' + c);
      marker.append(tip);
      defs.append(marker);
    }
    svg.append(defs);

    const points = names.map((_, i) => {
      const angle = -Math.PI / 2 + (2 * Math.PI * i) / n;
      return { x: center + ringR * Math.cos(angle), y: center + ringR * Math.sin(angle), angle };
    });

    if (perm) {
      const seen = new Array(n).fill(false);
      let cycle = 0;
      let order = 0;
      for (let start = 0; start < n; start++) {
        if (seen[start]) continue;
        let g = start;
        while (!seen[g]) {
          seen[g] = true;
          const a = points[g];
          const b = points[perm[g]];
          const dx = b.x - a.x;
          const dy = b.y - a.y;
          const dist = Math.hypot(dx, dy) || 1;
          const bend = dist * 0.16;
          const cx = (a.x + b.x) / 2 - (dy / dist) * bend;
          const cy = (a.y + b.y) / 2 + (dx / dist) * bend;
          // Trim both ends so the curve starts and stops at the node rims.
          const trim = (p, gap) => {
            const tx = cx - p.x;
            const ty = cy - p.y;
            const len = Math.hypot(tx, ty) || 1;
            return { x: p.x + (tx / len) * gap, y: p.y + (ty / len) * gap };
          };
          const from = trim(a, nodeR + 4);
          const to = trim(b, nodeR + 9);
          const color = cycle % 3;
          const path = s('path', {
            d: `M${from.x.toFixed(1)} ${from.y.toFixed(1)} Q${cx.toFixed(1)} ${cy.toFixed(1)} ${to.x.toFixed(1)} ${to.y.toFixed(1)}`,
            pathLength: 1,
            'marker-end': `url(#tip${color}${decor ? 'd' : ''})`,
            style: `--k:${order}`,
          });
          path.setAttribute('class', 'edge c' + color);
          svg.append(path);
          order++;
          g = perm[g];
        }
        cycle++;
      }
    }

    points.forEach((p, i) => {
      const node = s('circle', { cx: p.x.toFixed(1), cy: p.y.toFixed(1), r: nodeR });
      node.setAttribute('class', 'node');
      svg.append(node);
      if (decor) return;
      const cos = Math.cos(p.angle);
      const sin = Math.sin(p.angle);
      const vertical = Math.abs(cos) < 0.35;
      const label = s('text', {
        x: (center + (ringR + nodeR + 16) * cos).toFixed(1),
        y: (center + (ringR + nodeR + 16) * sin + (vertical ? (sin > 0 ? 22 : -4) : 9)).toFixed(1),
        'text-anchor': vertical ? 'middle' : cos > 0 ? 'start' : 'end',
      });
      label.setAttribute('class', 'glabel');
      label.textContent = shorten(names[i], n > 12 ? 7 : 10);
      svg.append(label);
    });

    return h('div', { class: 'graph' }, svg);
  }

  // ---------- Home ----------

  function viewHome() {
    const rooms = store.get('rooms', []);
    const art = h('div', { class: 'hero-art', 'aria-hidden': 'true' },
      graph(new Array(7).fill(''), [3, 4, 5, 6, 0, 1, 2], true));

    show(
      h('section', { class: 'hero' },
        art,
        h('h1', {}, t('hero1'), h('br'), t('hero2')),
        h('p', { class: 'lede' }, t('lede')),
        h('a', { class: 'btn', href: '#new' }, t('create')),
      ),
      rooms.length > 0 && h('section', {},
        h('h3', {}, t('yourRooms')),
        h('ul', { class: 'list' }, rooms.map((room) =>
          h('li', {},
            h('a', { class: 'room', href: '#admin=' + room.id }, room.title),
            h('span', { class: 'muted small' }, t('people', { n: room.personal.length })),
          ))),
      ),
      h('section', {},
        h('h3', {}, t('how')),
        h('ol', { class: 'steps' }, ['how1', 'how2', 'how3', 'how4'].map((key) => h('li', {}, t(key)))),
      ),
    );
  }

  // ---------- Create ----------

  const emptyDraft = () => ({
    title: '', budget: '', date: '', reveal: '', note: '', names: [], wishes: [], rules: [], noMutual: false, error: '',
  });
  let draft = emptyDraft();

  function viewNew() {
    const field = (key, labelKey, attrs) => h('label', { class: 'field' },
      h('span', {}, t(labelKey)),
      h('input', {
        type: 'text',
        value: draft[key],
        oninput: (e) => (draft[key] = e.target.value),
        ...attrs,
      }));

    const nameInput = h('input', {
      type: 'text',
      placeholder: t('namePh'),
      'aria-label': t('namePh'),
      maxlength: 200,
      enterkeyhint: 'done',
      'data-name-input': true,
      onkeydown: (e) => {
        if (e.key === 'Enter') {
          e.preventDefault();
          addNames();
        }
      },
    });

    function addNames() {
      const incoming = nameInput.value.split(/[,;\n]/).map((x) => x.trim().slice(0, 24)).filter(Boolean);
      draft.error = '';
      for (const name of incoming) {
        if (draft.names.length >= MAX_PEOPLE) break;
        if (draft.names.some((x) => x.toLowerCase() === name.toLowerCase())) {
          draft.error = t('dupe', { name });
          continue;
        }
        draft.names.push(name);
        draft.wishes.push('');
      }
      keepScroll = true;
      viewNew();
      app.querySelector('[data-name-input]')?.focus();
    }

    function removeName(index) {
      draft.names.splice(index, 1);
      draft.wishes.splice(index, 1);
      draft.rules = draft.rules
        .filter((r) => r.g !== index && r.r !== index)
        .map((r) => ({ g: r.g > index ? r.g - 1 : r.g, r: r.r > index ? r.r - 1 : r.r }));
      draft.error = '';
      keepScroll = true;
      viewNew();
    }

    const giverSelect = h('select', {},
      draft.names.map((name, i) => h('option', { value: i }, name)));
    const recipientSelect = h('select', {},
      draft.names.map((name, i) => h('option', { value: i }, name)));
    if (draft.names.length > 1) recipientSelect.value = '1';
    const bothWays = h('input', { type: 'checkbox' });

    function addRule() {
      const g = Number(giverSelect.value);
      const r = Number(recipientSelect.value);
      draft.error = '';
      if (g === r) {
        draft.error = t('selfRule');
      } else {
        const pairs = bothWays.checked ? [[g, r], [r, g]] : [[g, r]];
        for (const [a, b] of pairs) {
          if (!draft.rules.some((x) => x.g === a && x.r === b)) draft.rules.push({ g: a, r: b });
        }
      }
      keepScroll = true;
      viewNew();
    }

    async function submit() {
      keepScroll = true;
      if (draft.names.length < 3) {
        draft.error = t('min3');
        return viewNew();
      }
      if (!Number.isFinite(new Date(draft.reveal).getTime())) {
        draft.error = t('needReveal');
        return viewNew();
      }
      const setup = {
        title: draft.title.trim() || t('brand'),
        budget: draft.budget.trim(),
        date: '',
        reveal: draft.reveal,
        note: draft.note.trim(),
        names: [...draft.names],
        wishes: draft.wishes.map((w) => w.trim()),
        rules: draft.rules.map((r) => ({ ...r })),
        noMutual: draft.noMutual,
      };
      const room = createRoom(setup);
      if (!room) {
        draft.error = t('noDraw');
        return viewNew();
      }
      store.set('rooms', [room, ...store.get('rooms', [])]);
      draft = emptyDraft();
      keepScroll = false;
      location.hash = 'admin=' + room.id;
    }

    show(
      h('section', {},
        h('div', { class: 'eyebrow' }, t('newRoom')),
        h('h2', {}, t('whoPlays')),
      ),
      h('section', {},
        field('title', 'roomName', { placeholder: t('roomNamePh'), maxlength: 60 }),
        field('reveal', 'revealAt', { type: 'datetime-local' }),
        h('p', { class: 'muted small hint' }, t('revealAtHint')),
        field('budget', 'budget', { placeholder: t('budgetPh'), maxlength: 24 }),
        field('note', 'note', { placeholder: t('notePh'), maxlength: 140 }),
        h('div', { class: 'label' }, t('peopleLabel')),
        h('div', { class: 'row' },
          h('div', { class: 'grow' }, nameInput),
          h('button', { class: 'btn sm ghost', type: 'button', onclick: addNames }, t('add')),
        ),
        draft.names.length > 0 && h('ul', { class: 'list' }, draft.names.map((name, i) =>
          h('li', {},
            h('span', {}, name),
            h('button', {
              class: 'x',
              type: 'button',
              'aria-label': t('removeName', { name }),
              onclick: () => removeName(i),
            }, '×'),
          ))),
      ),
      draft.names.length >= 3 && h('section', {},
        h('h3', {}, t('restrictions')),
        h('p', { class: 'muted small' }, t('restrictionsHint')),
        h('div', { class: 'panel' },
          h('label', { class: 'field' }, h('span', {}, t('giver')), giverSelect),
          h('label', { class: 'field' }, h('span', {}, t('recipient')), recipientSelect),
          h('label', { class: 'check' }, bothWays, h('span', {}, t('bothWays'))),
          h('div', { class: 'actions' },
            h('button', { class: 'btn sm', type: 'button', onclick: addRule }, t('addRule')),
          ),
        ),
        h('p', { class: 'sub' }, t('rulesList')),
        draft.rules.length === 0 && h('p', { class: 'empty small' }, t('rulesEmpty')),
        draft.rules.length > 0 && h('ul', { class: 'list' }, draft.rules.map((rule, i) =>
          h('li', {},
            h('span', {}, t('ruleText', { a: draft.names[rule.g], b: draft.names[rule.r] })),
            h('button', {
              class: 'x',
              type: 'button',
              'aria-label': t('removeRule'),
              onclick: () => {
                draft.rules.splice(i, 1);
                draft.error = '';
                keepScroll = true;
                viewNew();
              },
            }, '×'),
          ))),
        h('label', { class: 'check', style: 'margin-top:18px' },
          h('input', {
            type: 'checkbox',
            checked: draft.noMutual,
            onchange: (e) => (draft.noMutual = e.target.checked),
          }),
          h('span', {}, t('noSwaps')),
        ),
      ),
      h('section', {},
        h('button', { class: 'btn', type: 'button', onclick: submit }, t('draw')),
        draft.error && h('p', { class: 'error', role: 'alert' }, draft.error),
      ),
    );
  }

  // ---------- Organizer ----------

  function viewAdmin(id) {
    const rooms = store.get('rooms', []);
    const saved = rooms.find((x) => x.id === id);
    if (!saved) return viewMissing(t('notSaved'));

    const room = decodeRoom(new URLSearchParams(saved.room.split('#')[1]));
    if (!room) return viewMissing(t('damaged'));

    const statusLine = () => h('p', { class: 'status small', role: 'status' });
    const privStatus = statusLine();

    // "Christmas" becomes "Christmas v2", then "Christmas v3", so redrawn rooms stay apart.
    function nextVersion(title) {
      const match = /^(.*?)\s+v(\d+)$/.exec(title);
      return match ? `${match[1]} v${Number(match[2]) + 1}` : `${title} v2`;
    }

    function redraw() {
      const setup = saved.setup || {};
      draft = {
        ...emptyDraft(),
        title: nextVersion(saved.title),
        budget: setup.budget || '',
        date: setup.date || '',
        reveal: setup.reveal || '',
        note: setup.note || '',
        names: saved.personal.map((p) => p.name),
        wishes: saved.personal.map(() => ''),
        rules: (setup.rules || []).map((r) => ({ ...r })),
        noMutual: Boolean(setup.noMutual),
      };
      location.hash = 'new';
    }

    show(
      roomHeader(room, t('sealedEyebrow')),
      h('section', {},
        h('h3', {}, t('privLinks')),
        h('p', { class: 'muted small' }, t('privHint')),
        h('ul', { class: 'list' }, saved.personal.map((person) => {
          // Links saved before the site moved keep their old address; serve them from this one.
          const url = baseUrl() + person.url.slice(person.url.indexOf('#'));
          const vars = { name: person.name, title: saved.title };
          const message = t('personalMsg', vars);
          // The words between [ and ] become the link.
          const html = escapeHtml(t('personalRich', vars))
            .replace('[', `<a href="${escapeHtml(url)}">`)
            .replace(']', '</a>');
          return h('li', {},
            h('span', {}, person.name),
            h('span', { class: 'row' },
              h('a', { class: 'btn sm ghost', href: url }, t('open')),
              copyButton(t('copy'), message + '\n' + url, ' ',
                () => (privStatus.textContent = t('copiedFor', { name: person.name })), html),
            ),
          );
        })),
        privStatus,
      ),
      h('section', {},
        h('h3', {}, t('redrawH')),
        h('p', { class: 'muted small' }, t('redrawHint')),
        h('button', { class: 'btn sm ghost', type: 'button', onclick: redraw }, t('redrawBtn')),
      ),
      h('section', {},
        h('button', {
          class: 'link-btn',
          type: 'button',
          onclick: () => {
            if (!confirm(t('removeConfirm'))) return;
            store.set('rooms', rooms.filter((x) => x.id !== id));
            location.hash = '';
          },
        }, t('removeRoom')),
      ),
    );
  }

  // ---------- Room ----------

  function holdButton(label, onDone) {
    const button = h('button', { class: 'hold', type: 'button' }, h('i'), h('span', {}, label));
    let timer = 0;
    const cancel = () => {
      clearTimeout(timer);
      timer = 0;
      button.classList.remove('holding');
    };
    const start = () => {
      if (timer) return;
      button.classList.add('holding');
      timer = setTimeout(() => {
        cancel();
        onDone();
      }, 1200);
    };
    button.addEventListener('pointerdown', start);
    for (const type of ['pointerup', 'pointerleave', 'pointercancel']) button.addEventListener(type, cancel);
    button.addEventListener('keydown', (e) => {
      if ((e.key === ' ' || e.key === 'Enter') && !e.repeat) start();
    });
    button.addEventListener('keyup', cancel);
    button.addEventListener('contextmenu', (e) => e.preventDefault());
    return button;
  }

  // Drop the key from the address bar so the pick cannot be reopened from it.
  function stripKey(room) {
    history.replaceState(null, '', location.pathname + location.search + '#' + room.link);
  }

  function viewPick(room, giver, loadPick) {
    const seenKey = `seen.${room.i}.${giver}`;
    const name = room.n[giver];
    const again = () => viewPick(room, giver, loadPick);

    if (store.get(seenKey, false)) {
      refresh = again;
      return viewSealed(room, t('alreadyNote', { name }));
    }

    function opened(pick) {
      refresh = () => opened(pick);
      show(
        roomHeader(room, t('privateLink')),
        h('section', {},
          h('h3', {}, t('youGive', { name })),
          h('div', { class: 'pick' }, room.n[pick.recipient]),
          pick.wish && h('div', { class: 'wish-box' },
            h('div', { class: 'label' }, t('wishH')),
            h('p', {}, pick.wish),
          ),
          h('p', { class: 'muted small' }, t('remember')),
          h('div', { class: 'actions' },
            h('button', { class: 'btn', type: 'button', onclick: () => route() }, t('gotIt')),
          ),
        ),
      );
    }

    refresh = again;
    const slot = h('section', {},
      h('h3', {}, t('forOnly', { name })),
      h('p', {}, t('forOnlyP', { name })),
      holdButton(t('holdOpen'), async () => {
        let pick;
        try {
          pick = await loadPick();
        } catch {
          return slot.replaceChildren(h('p', { class: 'error' }, t('damagedAsk')));
        }
        store.set(seenKey, true);
        opened(pick);
      }),
    );
    show(roomHeader(room, t('privateLink')), slot);
  }

  // The guess card: the room's graph drawn on a canvas so it can be copied as a picture.
  // With `perm` it becomes the result card: right guesses green, wrong ones red and dashed.
  function drawCard(canvas, room, guesses, who, perm) {
    const n = room.n.length;
    const width = 1080;
    const pad = 64;
    const top = 250;
    const cx = width / 2;
    const cy = top + 385;
    const ringR = 290;
    const nodeR = n > 12 ? 11 : 16;
    canvas.width = width;
    canvas.height = top + 770 + (perm ? 70 : 30);
    const ctx = canvas.getContext('2d');
    const fit = (text, max) => {
      let out = text;
      while (out.length > 1 && ctx.measureText(out).width > max) out = out.slice(0, -2) + '…';
      return out;
    };
    const valid = (g) => guesses[g] >= 0 && guesses[g] < n && guesses[g] !== g;

    ctx.fillStyle = '#0b1a17';
    ctx.fillRect(0, 0, width, canvas.height);
    ctx.fillStyle = '#ff4f3a';
    ctx.fillRect(0, 0, width, 10);
    ctx.textBaseline = 'alphabetic';
    ctx.textAlign = 'left';

    let titleMax = width - pad * 2;
    if (perm) {
      const scored = room.n.map((_, g) => g).filter(valid);
      const hits = scored.filter((g) => guesses[g] === perm[g]).length;
      ctx.fillStyle = '#e8c268';
      ctx.font = '900 96px Unbounded, sans-serif';
      ctx.textAlign = 'right';
      const score = hits + '/' + scored.length;
      ctx.fillText(score, width - pad, 190);
      titleMax -= ctx.measureText(score).width + 40;
      ctx.textAlign = 'left';
    }

    ctx.fillStyle = '#e8c268';
    ctx.font = '500 26px Unbounded, sans-serif';
    ctx.fillText((t('brand') + ' · ' + t(perm ? 'cardResult' : 'cardTitle')).toUpperCase(), pad, 92);

    ctx.fillStyle = '#f1efe6';
    ctx.font = '700 54px Unbounded, sans-serif';
    ctx.fillText(fit(room.t || t('brand'), titleMax), pad, 168);

    const stamp = new Date().toLocaleDateString(lang === 'uk' ? 'uk-UA' : 'en-GB');
    ctx.fillStyle = '#8ba69c';
    ctx.font = '500 30px Onest, sans-serif';
    const by = who >= 0 ? t('cardBy', { name: room.n[who] }) + ' · ' : '';
    ctx.fillText(fit(by + stamp, titleMax), pad, 224);

    const points = room.n.map((_, i) => {
      const angle = -Math.PI / 2 + (2 * Math.PI * i) / n;
      return { x: cx + ringR * Math.cos(angle), y: cy + ringR * Math.sin(angle), angle };
    });

    ctx.lineCap = 'round';
    for (let g = 0; g < n; g++) {
      if (!valid(g)) continue;
      const a = points[g];
      const b = points[guesses[g]];
      const dx = b.x - a.x;
      const dy = b.y - a.y;
      const dist = Math.hypot(dx, dy) || 1;
      const qx = (a.x + b.x) / 2 - (dy / dist) * dist * 0.16;
      const qy = (a.y + b.y) / 2 + (dx / dist) * dist * 0.16;
      const trim = (p, gap) => {
        const len = Math.hypot(qx - p.x, qy - p.y) || 1;
        return { x: p.x + ((qx - p.x) / len) * gap, y: p.y + ((qy - p.y) / len) * gap };
      };
      const from = trim(a, nodeR + 6);
      const to = trim(b, nodeR + 12);
      const wrong = perm && guesses[g] !== perm[g];
      const color = wrong ? '#ff4f3a' : '#7fd1b0';
      ctx.strokeStyle = color;
      ctx.fillStyle = color;
      ctx.lineWidth = 5;
      ctx.setLineDash(wrong ? [4, 14] : []);
      ctx.beginPath();
      ctx.moveTo(from.x, from.y);
      ctx.quadraticCurveTo(qx, qy, to.x, to.y);
      ctx.stroke();
      ctx.setLineDash([]);
      const tip = Math.atan2(to.y - qy, to.x - qx);
      ctx.beginPath();
      ctx.moveTo(to.x + 10 * Math.cos(tip), to.y + 10 * Math.sin(tip));
      ctx.lineTo(to.x - 16 * Math.cos(tip - 0.5), to.y - 16 * Math.sin(tip - 0.5));
      ctx.lineTo(to.x - 16 * Math.cos(tip + 0.5), to.y - 16 * Math.sin(tip + 0.5));
      ctx.closePath();
      ctx.fill();
    }

    ctx.font = '600 32px Onest, sans-serif';
    points.forEach((p, i) => {
      ctx.beginPath();
      ctx.arc(p.x, p.y, nodeR, 0, Math.PI * 2);
      ctx.fillStyle = i === who ? '#e8c268' : '#0b1a17';
      ctx.fill();
      ctx.lineWidth = 4;
      ctx.strokeStyle = i === who ? '#e8c268' : '#f1efe6';
      ctx.stroke();
      const cos = Math.cos(p.angle);
      const sin = Math.sin(p.angle);
      const vertical = Math.abs(cos) < 0.35;
      ctx.textAlign = vertical ? 'center' : cos > 0 ? 'left' : 'right';
      ctx.fillStyle = i === who ? '#e8c268' : '#f1efe6';
      ctx.fillText(
        shorten(room.n[i], n > 12 ? 7 : 10),
        cx + (ringR + nodeR + 18) * cos,
        cy + (ringR + nodeR + 18) * sin + (vertical ? (sin > 0 ? 28 : -6) : 11),
      );
    });

    if (perm) {
      ctx.textAlign = 'left';
      ctx.fillStyle = '#8ba69c';
      ctx.font = '500 26px Onest, sans-serif';
      ctx.fillText(t('cardLegend'), pad, canvas.height - 40);
    }
  }

  function loadCardFonts(redraw) {
    if (!document.fonts || !document.fonts.load) return;
    Promise.all([
      document.fonts.load('900 96px Unbounded'),
      document.fonts.load('700 54px Unbounded'),
      document.fonts.load('500 26px Unbounded'),
      document.fonts.load('600 32px Onest'),
      document.fonts.load('500 30px Onest'),
    ]).then(redraw, () => {});
  }

  // Copy and save buttons for a card canvas. `ready` says whether there is anything to export.
  function cardActions(canvas, fileName, ready) {
    const status = h('p', { class: 'status small', role: 'status' });
    const toBlob = () => new Promise((resolve) => canvas.toBlob(resolve, 'image/png'));

    async function save(messageKey) {
      const url = URL.createObjectURL(await toBlob());
      const link = h('a', { href: url, download: fileName });
      document.body.append(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 5000);
      status.textContent = t(messageKey);
    }

    async function copy() {
      if (!ready()) return (status.textContent = t('cardEmpty'));
      try {
        // Passing the promise keeps the write inside the tap gesture, which Safari requires.
        await navigator.clipboard.write([new ClipboardItem({ 'image/png': toBlob() })]);
        status.textContent = t('cardCopied');
      } catch {
        await save('cardNoCopy');
      }
    }

    return {
      status,
      buttons: h('div', { class: 'actions' },
        h('button', { class: 'btn sm', type: 'button', onclick: copy }, t('copyCard')),
        h('button', {
          class: 'btn sm ghost',
          type: 'button',
          onclick: () => (ready() ? save('cardSaved') : (status.textContent = t('cardEmpty'))),
        }, t('saveCard')),
      ),
    };
  }

  let quizOpen = false;

  // Who is looking is decided by the link in use, never by what was opened here before,
  // so several people's links can be opened on one device without mixing them up.
  function whoAmI(room) {
    return { who: Number.isInteger(room.me) ? room.me : -1 };
  }

  // Guesses saved before they were kept per person live under the room-wide key.
  function loadGuesses(room) {
    return store.get(guessKey(room), null) || store.get('guess.' + room.i, []);
  }

  function guessKey(room) {
    return 'guess.' + room.i + (room.me >= 0 ? '.' + room.me : '');
  }

  function quizSection(room) {
    const n = room.n.length;
    const { who } = whoAmI(room);
    const saved = loadGuesses(room);
    const guesses = Array.from({ length: n }, (_, i) => (Number.isInteger(saved[i]) ? saved[i] : -1));

    // Hidden until asked for, so nobody nearby reads the guesses over a shoulder.
    if (!quizOpen) {
      return h('section', {},
        h('h3', {}, t('guessH')),
        h('p', { class: 'muted small' }, t('guessHidden')),
        h('button', {
          class: 'btn sm',
          type: 'button',
          onclick: () => {
            quizOpen = true;
            keepScroll = true;
            refresh();
          },
        }, t('showGuesses')),
      );
    }

    const canvas = h('canvas', { role: 'img', 'aria-label': t('graphFull') });
    const redraw = () => drawCard(canvas, room, guesses, who, null);
    const card = cardActions(canvas, 'secret-santa-guesses.png',
      () => guesses.some((r) => r >= 0));

    redraw();
    loadCardFonts(redraw);

    return h('section', {},
      h('h3', {}, t('guessH')),
      h('p', { class: 'muted small' }, t('guessHint')),
      h('div', { class: 'card-preview' }, canvas),
      h('div', { class: 'quiz' }, room.n.map((name, g) => {
        const select = h('select', {
          'aria-label': t('givesTo', { name }),
          onchange: (e) => {
            guesses[g] = Number(e.target.value);
            store.set(guessKey(room), guesses);
            card.status.textContent = '';
            redraw();
          },
        },
          h('option', { value: -1 }, t('noGuess')),
          room.n.map((other, r) => (r === g ? null : h('option', { value: r }, other))),
        );
        select.value = String(guesses[g]);
        return h('div', { class: 'quiz-row' },
          h('span', { class: 'giver' }, name),
          h('span', { class: 'arrow' }, '→'),
          select,
        );
      })),
      h('p', { class: 'muted small' }, t('guessAuto')),
      card.buttons,
      card.status,
      h('button', {
        class: 'link-btn',
        type: 'button',
        onclick: () => {
          quizOpen = false;
          keepScroll = true;
          refresh();
        },
      }, t('hideGuesses')),
    );
  }

  function viewSealed(room, notice) {
    const timeUp = room.u > 0 && Date.now() >= room.u * 1000;
    const slot = h('section', {});
    if (notice) slot.append(h('p', { class: 'notice' }, notice));
    if (timeUp) {
      slot.append(
        h('h3', {}, t('timeUp')),
        h('p', {}, t('timeUpP')),
        holdButton(t('holdReveal'), async () => {
          try {
            const perm = await room.loadTimed();
            store.set('revealed.' + room.i, perm);
            viewRevealed(room, perm);
          } catch {
            slot.replaceChildren(h('p', { class: 'error' }, t('damaged')));
          }
        }),
      );
    } else {
      slot.append(h('h3', {}, t('sealedH')), h('p', { class: 'muted small' }, t('sealedP')));
    }
    show(
      roomHeader(room, t('roomEyebrow', { people: t('people', { n: room.n.length }) })),
      slot,
      quizSection(room),
    );
  }

  function viewRevealed(room, perm) {
    refresh = () => viewRevealed(room, perm);
    const n = room.n.length;
    const { who } = whoAmI(room);
    const saved = loadGuesses(room);
    const guesses = Array.from({ length: n }, (_, i) => (Number.isInteger(saved[i]) ? saved[i] : -1));
    const scored = guesses.some((r) => r >= 0 && r < n);

    let result = null;
    if (scored) {
      const canvas = h('canvas', { role: 'img', 'aria-label': t('resultH') });
      const redraw = () => drawCard(canvas, room, guesses, who, perm);
      const card = cardActions(canvas, 'secret-santa-result.png', () => true);
      redraw();
      loadCardFonts(redraw);
      result = h('section', {},
        h('h3', {}, t('resultH')),
        h('p', { class: 'muted small' }, t('resultHint')),
        h('div', { class: 'card-preview' }, canvas),
        card.buttons,
        card.status,
      );
    }

    show(
      roomHeader(room, t('revealed')),
      h('section', {},
        h('h3', {}, t('whoGave')),
        graph(room.n, perm),
      ),
      result,
      h('section', {},
        h('h3', {}, t('fullList')),
        h('ul', { class: 'list' }, room.n.map((name, g) =>
          h('li', {}, h('span', {}, name, h('span', { class: 'arrow' }, '→'), room.n[perm[g]])))),
      ),
    );
  }

  // The reveal link stays shut until the reveal time, or the exchange date if no time is set.
  function revealLock(room) {
    const locale = lang === 'uk' ? 'uk-UA' : 'en-GB';
    if (room.u) {
      const at = new Date(room.u * 1000);
      return {
        locked: Date.now() < at.getTime(),
        when: at.toLocaleString(locale, { day: 'numeric', month: 'long', hour: '2-digit', minute: '2-digit' }),
      };
    }
    const day = daysUntil(room.d);
    if (!day) return { locked: false, when: '' };
    return {
      locked: day.days > 0,
      when: day.target.toLocaleDateString(locale, { day: 'numeric', month: 'long' }),
    };
  }

  function viewRevealGate(room, perm) {
    const lock = revealLock(room);
    if (lock.locked) {
      return show(
        roomHeader(room, t('revealLink')),
        h('section', {},
          h('h3', {}, t('tooEarlyH')),
          h('p', {}, t('tooEarlyP', { when: lock.when })),
          h('div', { class: 'actions' }, h('a', { class: 'btn ghost', href: '#' + room.link }, t('goRoom'))),
        ),
      );
    }
    show(
      roomHeader(room, t('revealLink')),
      h('section', {},
        h('h3', {}, t('spoilerH')),
        h('p', {}, t('spoilerP')),
        holdButton(t('holdReveal'), () => {
          store.set('revealed.' + room.i, perm);
          stripKey(room);
          viewRevealed(room, perm);
        }),
        h('div', { class: 'actions' }, h('a', { class: 'btn ghost', href: '#' + room.link }, t('notYet'))),
      ),
    );
  }

  function viewMissing(text) {
    show(
      h('section', {},
        h('div', { class: 'eyebrow' }, t('nothing')),
        h('h2', {}, text),
        h('div', { class: 'actions' }, h('a', { class: 'btn', href: '#' }, t('home'))),
      ),
    );
  }

  async function viewRoom(params, room) {
    if (!room) return viewMissing(t('damaged'));
    const n = room.n.length;

    room.me = -1;
    if (params.has('p')) {
      try {
        room.me = room.pickGiver(params.get('p'));
      } catch {
        room.me = -1;
      }
      if (room.me < 0) return viewMissing(t('damaged'));
      room.link += '&p=' + params.get('p');
    }

    const stored = store.get('revealed.' + room.i, null);
    if (validPerm(stored, n)) return viewRevealed(room, stored);

    if (room.me >= 0) {
      const token = params.get('p');
      return viewPick(room, room.me, () => room.loadPick(token));
    }

    if (params.has('k') && !params.has('pick')) {
      try {
        return viewRevealGate(room, await room.loadAll(params.get('k')));
      } catch {
        return viewMissing(t('damaged'));
      }
    }

    viewSealed(room);
  }

  // ---------- Router ----------

  function route() {
    refresh = () => route();
    const hash = location.hash.slice(1);
    const params = new URLSearchParams(hash);

    const isRoom = params.has('s') || params.has('r');
    const room = isRoom ? decodeRoom(params) : null;
    lang = pickLang(room && room.l);
    renderChrome();

    if (isRoom) return viewRoom(params, room);
    if (params.has('admin')) return viewAdmin(params.get('admin'));
    if (hash === 'new') return viewNew();
    viewHome();
  }

  window.addEventListener('hashchange', () => {
    quizOpen = false;
    route();
  });
  route();

  // ---------- Snow ----------

  (function snow() {
    if (matchMedia('(prefers-reduced-motion: reduce)').matches) return;
    const canvas = document.getElementById('snow');
    const ctx = canvas.getContext('2d');
    let width = 0;
    let height = 0;
    let flakes = [];

    function resize() {
      const ratio = Math.min(devicePixelRatio || 1, 2);
      width = innerWidth;
      height = innerHeight;
      canvas.width = width * ratio;
      canvas.height = height * ratio;
      ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
      const count = Math.round(Math.min(70, (width * height) / 16000));
      flakes = Array.from({ length: count }, () => ({
        x: Math.random() * width,
        y: Math.random() * height,
        r: 0.6 + Math.random() * 1.8,
        v: 0.15 + Math.random() * 0.5,
        drift: Math.random() * Math.PI * 2,
      }));
    }

    function tick() {
      ctx.clearRect(0, 0, width, height);
      ctx.fillStyle = 'rgba(241, 239, 230, 0.5)';
      for (const f of flakes) {
        f.y += f.v;
        f.drift += 0.008;
        f.x += Math.sin(f.drift) * 0.25;
        if (f.y > height + 4) {
          f.y = -4;
          f.x = Math.random() * width;
        }
        ctx.beginPath();
        ctx.arc(f.x, f.y, f.r, 0, Math.PI * 2);
        ctx.fill();
      }
      if (!document.hidden) requestAnimationFrame(tick);
    }

    document.addEventListener('visibilitychange', () => {
      if (!document.hidden) requestAnimationFrame(tick);
    });
    addEventListener('resize', resize);
    resize();
    requestAnimationFrame(tick);
  })();
})();
