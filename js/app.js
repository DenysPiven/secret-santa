(() => {
  'use strict';

  const app = document.getElementById('app');
  const MAX_PEOPLE = 30;
  const WISH_BYTES = 160;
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
    document.querySelector('.brand').textContent = t('brand');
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

  async function seal(rawKey, plain) {
    const iv = randomBytes(12);
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await aesKey(rawKey), plain);
    const out = new Uint8Array(12 + ct.byteLength);
    out.set(iv);
    out.set(new Uint8Array(ct), 12);
    return out;
  }

  async function unseal(rawKey, sealed) {
    const plain = await crypto.subtle.decrypt(
      { name: 'AES-GCM', iv: sealed.slice(0, 12) },
      await aesKey(rawKey),
      sealed.slice(12),
    );
    return new Uint8Array(plain);
  }

  // A pick is the recipient index, plus the recipient's wish padded to a fixed
  // size so ciphertext lengths say nothing about who drew whom.
  function packPick(recipient, wish, withWishes) {
    if (!withWishes) return new Uint8Array([recipient]);
    let bytes = new Uint8Array(0);
    let text = '';
    for (const ch of wish) {
      const next = utf8.encode(text + ch);
      if (next.length > WISH_BYTES) break;
      text += ch;
      bytes = next;
    }
    const out = new Uint8Array(2 + WISH_BYTES);
    out[0] = recipient;
    out[1] = bytes.length;
    out.set(bytes, 2);
    return out;
  }

  function unpackPick(plain) {
    const wish = plain.length >= 2 ? fromUtf8.decode(plain.slice(2, 2 + plain[1])) : '';
    return { recipient: plain[0], wish };
  }

  function encodeRoom(room) {
    return toB64(utf8.encode(JSON.stringify(room)));
  }

  function decodeRoom(text) {
    const room = JSON.parse(fromUtf8.decode(fromB64(text)));
    const ok =
      room && room.v === 1 && typeof room.i === 'string' && Array.isArray(room.n) &&
      Array.isArray(room.c) && room.n.length === room.c.length && room.n.length >= 2 &&
      room.n.length <= MAX_PEOPLE && room.n.every((x) => typeof x === 'string') &&
      typeof room.a === 'string';
    if (!ok) throw new Error('Bad room');
    for (const key of ['t', 'b', 'd', 'm', 'l']) {
      if (typeof room[key] !== 'string') room[key] = '';
    }
    return room;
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

  async function createRoom(setup) {
    const { names, wishes } = setup;
    const forbidden = new Set(setup.rules.map((r) => r.g + '>' + r.r));
    const perm = drawNames(names.length, forbidden, setup.noMutual);
    if (!perm) return null;

    const withWishes = wishes.some(Boolean);
    const id = toB64(randomBytes(9));
    const revealKey = randomBytes(16);
    const personKeys = names.map(() => randomBytes(16));
    const sealedPicks = await Promise.all(perm.map((recipient, giver) =>
      seal(personKeys[giver], packPick(recipient, wishes[recipient] || '', withWishes))));
    const sealedAll = await seal(revealKey, new Uint8Array(perm));

    const payload = { v: 1, i: id, t: setup.title, n: names, c: sealedPicks.map(toB64), a: toB64(sealedAll), l: lang };
    if (setup.budget) payload.b = setup.budget;
    if (setup.date) payload.d = setup.date;
    if (setup.note) payload.m = setup.note;
    const roomUrl = baseUrl() + '#r=' + encodeRoom(payload);

    return {
      id,
      title: setup.title,
      created: Date.now(),
      setup,
      room: roomUrl,
      personal: names.map((name, i) => ({
        name,
        url: roomUrl + '&p=' + i + '.' + toB64(personKeys[i]),
      })),
      reveal: roomUrl + '&k=' + toB64(revealKey),
      pick: roomUrl + '&k=' + toB64(revealKey) + '&pick=1',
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

  function copyButton(label, text, extraClass, onCopied) {
    const button = h('button', {
      class: 'btn sm ' + (extraClass || 'ghost'),
      type: 'button',
      onclick: async () => {
        await copyText(text);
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
    const parts = [];
    if (room.b) parts.push(t('budgetIs', { x: room.b }));
    const when = daysUntil(room.d);
    if (when) {
      parts.push(when.target.toLocaleDateString(lang === 'uk' ? 'uk-UA' : 'en-GB', {
        day: 'numeric',
        month: 'long',
        year: 'numeric',
      }));
      if (when.days === 0) parts.push(t('today'));
      else if (when.days > 0) parts.push(t('daysLeft', { n: when.days }));
    }
    return [
      parts.length > 0 && h('p', { class: 'meta' }, parts.join(' · ')),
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
    title: '', budget: '', date: '', note: '', names: [], wishes: [], rules: [], noMutual: false, error: '',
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
      const setup = {
        title: draft.title.trim() || t('brand'),
        budget: draft.budget.trim(),
        date: draft.date,
        note: draft.note.trim(),
        names: [...draft.names],
        wishes: draft.wishes.map((w) => w.trim()),
        rules: draft.rules.map((r) => ({ ...r })),
        noMutual: draft.noMutual,
      };
      const room = await createRoom(setup);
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
        h('div', { class: 'pair' },
          field('budget', 'budget', { placeholder: t('budgetPh'), maxlength: 24 }),
          field('date', 'date', { type: 'date' }),
        ),
        field('note', 'note', { placeholder: t('notePh'), maxlength: 140 }),
        h('div', { class: 'label' }, t('peopleLabel')),
        h('div', { class: 'row' },
          h('div', { class: 'grow' }, nameInput),
          h('button', { class: 'btn sm ghost', type: 'button', onclick: addNames }, t('add')),
        ),
        draft.names.length > 0 && h('ul', { class: 'list' }, draft.names.map((name, i) =>
          h('li', { class: 'person' },
            h('div', { class: 'grow' },
              h('span', {}, name),
              h('input', {
                class: 'wish',
                type: 'text',
                placeholder: t('wishPh'),
                'aria-label': t('wishPh'),
                maxlength: 80,
                value: draft.wishes[i],
                oninput: (e) => (draft.wishes[i] = e.target.value),
              }),
            ),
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

    let room;
    try {
      room = decodeRoom(new URLSearchParams(saved.room.split('#')[1]).get('r'));
    } catch {
      return viewMissing(t('damaged'));
    }

    const canShare = typeof navigator.share === 'function';
    const statusLine = () => h('p', { class: 'status small', role: 'status' });
    const privStatus = statusLine();
    const roomStatus = statusLine();
    const hidden = (labelKey, copyKey, url) => {
      const slot = h('div', {});
      const status = statusLine();
      slot.append(h('button', {
        class: 'btn sm ghost',
        type: 'button',
        onclick: () => slot.replaceChildren(
          h('div', { class: 'actions' },
            copyButton(t(copyKey), url, '', () => (status.textContent = t('linkCopied')))),
          status,
        ),
      }, t(labelKey)));
      return slot;
    };

    function redraw() {
      const setup = saved.setup || {};
      draft = {
        ...emptyDraft(),
        title: saved.title,
        budget: setup.budget || '',
        date: setup.date || '',
        note: setup.note || '',
        names: saved.personal.map((p) => p.name),
        wishes: saved.personal.map((_, i) => (setup.wishes && setup.wishes[i]) || ''),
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
          const message = t('personalMsg', { name: person.name, title: saved.title });
          return h('li', {},
            h('span', {}, person.name),
            h('span', { class: 'row' },
              canShare && h('button', {
                class: 'btn sm ghost',
                type: 'button',
                onclick: () => navigator.share({ text: message, url: person.url }).catch(() => {}),
              }, t('share')),
              copyButton(t('copy'), message + '\n' + person.url, '',
                () => (privStatus.textContent = t('copiedFor', { name: person.name }))),
            ),
          );
        })),
        privStatus,
      ),
      h('section', {},
        h('h3', {}, t('roomLinkH')),
        h('p', { class: 'muted small' }, t('roomLinkHint')),
        h('div', { class: 'actions' },
          copyButton(t('copyRoom'), saved.room, ' ', () => (roomStatus.textContent = t('linkCopied'))),
          h('a', { class: 'btn sm ghost', href: saved.room }, t('openRoom')),
        ),
        roomStatus,
      ),
      h('section', {},
        h('h3', {}, t('afterH')),
        h('p', { class: 'muted small' }, t('afterHint')),
        hidden('getReveal', 'copyReveal', saved.reveal),
      ),
      h('section', {},
        h('h3', {}, t('oneLinkH')),
        h('p', { class: 'muted small' }, t('oneLinkHint')),
        hidden('getShared', 'copyShared', saved.pick),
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
  function stripKey(packed) {
    history.replaceState(null, '', location.pathname + location.search + '#r=' + packed);
  }

  function viewPick(room, packed, giver, loadPick) {
    const seenKey = `seen.${room.i}.${giver}`;
    const name = room.n[giver];
    const again = () => viewPick(room, packed, giver, loadPick);

    if (store.get(seenKey, false)) {
      refresh = again;
      return show(
        roomHeader(room, t('privateLink')),
        h('section', {},
          h('h3', {}, t('alreadyH')),
          h('p', {}, t('alreadyP', { name })),
          h('div', { class: 'actions' }, h('a', { class: 'btn ghost', href: '#r=' + packed }, t('goRoom'))),
        ),
      );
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
        store.set('me.' + room.i, giver);
        stripKey(packed);
        opened(pick);
      }),
    );
    show(roomHeader(room, t('privateLink')), slot);
  }

  function viewChoose(room, packed, perm) {
    refresh = () => viewChoose(room, packed, perm);
    show(
      roomHeader(room, t('sharedLink')),
      h('section', {},
        h('h3', {}, t('whoAreYou')),
        h('p', { class: 'muted small' }, t('tapOwn')),
        h('div', { class: 'who' }, room.n.map((name, i) =>
          h('button', {
            type: 'button',
            disabled: store.get(`seen.${room.i}.${i}`, false),
            onclick: () => viewPick(room, packed, i, async () => ({ recipient: perm[i], wish: '' })),
          }, name))),
      ),
    );
  }

  function drawCard(canvas, room, guesses, who, me) {
    const rows = [];
    for (let g = 0; g < room.n.length; g++) if (g !== me) rows.push(g);
    const width = 1080;
    const pad = 64;
    const rowH = 78;
    const top = 290;
    canvas.width = width;
    canvas.height = top + rows.length * rowH + 56;
    const ctx = canvas.getContext('2d');
    const fit = (text, max) => {
      let out = text;
      while (out.length > 1 && ctx.measureText(out).width > max) out = out.slice(0, -2) + '…';
      return out;
    };

    ctx.fillStyle = '#0b1a17';
    ctx.fillRect(0, 0, width, canvas.height);
    ctx.fillStyle = '#ff4f3a';
    ctx.fillRect(0, 0, width, 10);
    ctx.textBaseline = 'alphabetic';

    ctx.fillStyle = '#e8c268';
    ctx.font = '500 26px Unbounded, sans-serif';
    ctx.fillText((t('brand') + ' · ' + t('cardTitle')).toUpperCase(), pad, 92);

    ctx.fillStyle = '#f1efe6';
    ctx.font = '700 54px Unbounded, sans-serif';
    ctx.fillText(fit(room.t || t('brand'), width - pad * 2), pad, 168);

    const stamp = new Date().toLocaleDateString(lang === 'uk' ? 'uk-UA' : 'en-GB');
    ctx.fillStyle = '#8ba69c';
    ctx.font = '500 30px Onest, sans-serif';
    const by = who >= 0 ? t('cardBy', { name: room.n[who] }) + ' · ' : '';
    ctx.fillText(fit(by + stamp, width - pad * 2), pad, 224);

    rows.forEach((g, i) => {
      const y = top + i * rowH;
      ctx.fillStyle = '#2f584a';
      ctx.fillRect(pad, y - 50, width - pad * 2, 2);
      ctx.font = '600 38px Onest, sans-serif';
      ctx.fillStyle = '#f1efe6';
      ctx.fillText(fit(room.n[g], 400), pad, y);
      ctx.fillStyle = '#ff4f3a';
      ctx.fillText('→', 500, y);
      const known = guesses[g] >= 0 && guesses[g] < room.n.length;
      ctx.fillStyle = known ? '#7fd1b0' : '#55736a';
      ctx.fillText(known ? fit(room.n[guesses[g]], width - pad - 570) : '?', 570, y);
    });
  }

  function quizSection(room) {
    const n = room.n.length;
    const me = store.get('me.' + room.i, -1);
    const saved = store.get('guess.' + room.i, []);
    const guesses = Array.from({ length: n }, (_, i) => (Number.isInteger(saved[i]) ? saved[i] : -1));
    let who = me >= 0 ? me : store.get('who.' + room.i, -1);
    if (!(who >= 0 && who < n)) who = -1;
    // Your own row is left out: you know that answer, and the card goes to the chat.
    const self = who;

    const canvas = h('canvas', { 'aria-label': t('cardH') });
    const status = h('p', { class: 'status small', role: 'status' });
    const redraw = () => drawCard(canvas, room, guesses, who, self);
    const hasGuess = () => guesses.some((r, g) => g !== self && r >= 0);
    const toBlob = () => new Promise((resolve) => canvas.toBlob(resolve, 'image/png'));

    async function saveCard(messageKey) {
      const url = URL.createObjectURL(await toBlob());
      const link = h('a', { href: url, download: 'secret-santa-guesses.png' });
      document.body.append(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 5000);
      status.textContent = t(messageKey);
    }

    async function copyCard() {
      if (!hasGuess()) return (status.textContent = t('cardEmpty'));
      try {
        // Passing the promise keeps the write inside the tap gesture, which Safari requires.
        await navigator.clipboard.write([new ClipboardItem({ 'image/png': toBlob() })]);
        status.textContent = t('cardCopied');
      } catch {
        await saveCard('cardNoCopy');
      }
    }

    const whoSelect = h('select', {
      onchange: (e) => {
        store.set('who.' + room.i, Number(e.target.value));
        keepScroll = true;
        refresh();
      },
    },
      h('option', { value: -1 }, t('choose')),
      room.n.map((name, i) => h('option', { value: i }, name)),
    );
    whoSelect.value = String(who);

    redraw();
    if (document.fonts && document.fonts.ready) {
      Promise.all([
        document.fonts.load('700 54px Unbounded'),
        document.fonts.load('600 38px Onest'),
        document.fonts.load('500 30px Onest'),
      ]).then(redraw, () => {});
    }

    return h('section', {},
      h('h3', {}, t('guessH')),
      h('p', { class: 'muted small' }, t('guessHint')),
      room.n.map((name, g) => {
        if (g === self) return null;
        const select = h('select', {
          'aria-label': t('givesTo', { name }),
          onchange: (e) => {
            guesses[g] = Number(e.target.value);
            store.set('guess.' + room.i, guesses);
            status.textContent = '';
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
      }),
      h('p', { class: 'muted small', style: 'margin-top:10px' }, t('guessAuto')),
      h('div', { class: 'card-preview' },
        h('p', { class: 'sub' }, t('cardH')),
        me < 0 && h('label', { class: 'field' }, h('span', {}, t('guessWho')), whoSelect),
        canvas,
        h('div', { class: 'actions' },
          h('button', { class: 'btn sm', type: 'button', onclick: copyCard }, t('copyCard')),
          h('button', {
            class: 'btn sm ghost',
            type: 'button',
            onclick: () => (hasGuess() ? saveCard('cardSaved') : (status.textContent = t('cardEmpty'))),
          }, t('saveCard')),
        ),
        status,
      ),
    );
  }

  function viewSealed(room) {
    show(
      roomHeader(room, t('roomEyebrow', { people: t('people', { n: room.n.length }) })),
      h('section', {},
        h('h3', {}, t('sealedH')),
        h('p', { class: 'muted small' }, t('sealedP')),
        graph(room.n, null),
      ),
      quizSection(room),
    );
  }

  function viewRevealed(room, perm) {
    refresh = () => viewRevealed(room, perm);
    const n = room.n.length;
    const opened = store.get('me.' + room.i, -1);
    const me = opened >= 0 ? opened : store.get('who.' + room.i, -1);
    const guesses = store.get('guess.' + room.i, []);
    const scored = [];
    for (let g = 0; g < n; g++) {
      if (g !== me && Number.isInteger(guesses[g]) && guesses[g] >= 0 && guesses[g] < n) scored.push(g);
    }
    const hits = scored.filter((g) => guesses[g] === perm[g]).length;

    show(
      roomHeader(room, t('revealed')),
      h('section', {},
        h('h3', {}, t('whoGave')),
        graph(room.n, perm),
      ),
      scored.length > 0 && h('section', {},
        h('h3', {}, t('yourGuesses')),
        h('div', { class: 'score' }, hits, h('small', {}, ' ' + t('of', { n: scored.length }))),
        h('ul', { class: 'list' }, scored.map((g) => {
          const right = guesses[g] === perm[g];
          return h('li', {},
            h('span', {},
              room.n[g],
              h('span', { class: 'arrow' }, '→'),
              right ? null : h('span', { class: 'miss' }, room.n[guesses[g]]),
              right ? null : ' ',
              h('span', { class: 'hit' }, room.n[perm[g]]),
            ));
        })),
        h('div', { class: 'actions' },
          copyButton(t('copyScore'), t('scoreMsg', { title: room.t || t('brand'), hits, n: scored.length }))),
      ),
      h('section', {},
        h('h3', {}, t('fullList')),
        h('ul', { class: 'list' }, room.n.map((name, g) =>
          h('li', {}, h('span', {}, name, h('span', { class: 'arrow' }, '→'), room.n[perm[g]])))),
      ),
    );
  }

  function viewRevealGate(room, packed, perm) {
    show(
      roomHeader(room, t('revealLink')),
      h('section', {},
        h('h3', {}, t('spoilerH')),
        h('p', {}, t('spoilerP')),
        holdButton(t('holdReveal'), () => {
          store.set('revealed.' + room.i, perm);
          stripKey(packed);
          viewRevealed(room, perm);
        }),
        h('div', { class: 'actions' }, h('a', { class: 'btn ghost', href: '#r=' + packed }, t('notYet'))),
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
    const packed = params.get('r');
    if (!room) return viewMissing(t('damaged'));
    const n = room.n.length;

    const stored = store.get('revealed.' + room.i, null);
    if (validPerm(stored, n)) return viewRevealed(room, stored);

    if (params.has('p')) {
      const [indexText, keyText] = params.get('p').split('.');
      const giver = Number(indexText);
      if (!Number.isInteger(giver) || giver < 0 || giver >= n || !keyText) {
        return viewMissing(t('damaged'));
      }
      return viewPick(room, packed, giver, async () => {
        const pick = unpackPick(await unseal(fromB64(keyText), fromB64(room.c[giver])));
        if (!(pick.recipient < n) || pick.recipient === giver) throw new Error('Bad pick');
        return pick;
      });
    }

    if (params.has('k')) {
      let perm;
      try {
        perm = Array.from(await unseal(fromB64(params.get('k')), fromB64(room.a)));
        if (!validPerm(perm, n)) throw new Error('Bad draw');
      } catch {
        return viewMissing(t('damaged'));
      }
      return params.has('pick') ? viewChoose(room, packed, perm) : viewRevealGate(room, packed, perm);
    }

    viewSealed(room);
  }

  // ---------- Router ----------

  function route() {
    refresh = () => route();
    const hash = location.hash.slice(1);
    const params = new URLSearchParams(hash);

    let room = null;
    if (params.has('r')) {
      try {
        room = decodeRoom(params.get('r'));
      } catch {
        room = null;
      }
    }
    lang = pickLang(room && room.l);
    renderChrome();

    if (params.has('r')) return viewRoom(params, room);
    if (params.has('admin')) return viewAdmin(params.get('admin'));
    if (hash === 'new') return viewNew();
    viewHome();
  }

  window.addEventListener('hashchange', route);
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
