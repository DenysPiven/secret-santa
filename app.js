(() => {
  'use strict';

  const app = document.getElementById('app');
  const MAX_PEOPLE = 30;
  const SVG_NS = 'http://www.w3.org/2000/svg';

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
    window.scrollTo(0, 0);
  }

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
    del(key) {
      try {
        localStorage.removeItem('ss.' + key);
      } catch {
        /* ignore */
      }
    },
  };

  // ---------- Encoding and crypto ----------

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

  function encodeRoom(room) {
    return toB64(new TextEncoder().encode(JSON.stringify(room)));
  }

  function decodeRoom(text) {
    const room = JSON.parse(new TextDecoder().decode(fromB64(text)));
    const ok =
      room && room.v === 1 && typeof room.i === 'string' && Array.isArray(room.n) &&
      Array.isArray(room.c) && room.n.length === room.c.length && room.n.length >= 2 &&
      room.n.length <= MAX_PEOPLE && room.n.every((x) => typeof x === 'string') &&
      typeof room.a === 'string';
    if (!ok) throw new Error('Bad room');
    room.t = typeof room.t === 'string' ? room.t : 'Secret Santa';
    return room;
  }

  function validPerm(perm, n) {
    if (!perm || perm.length !== n) return false;
    const seen = new Set(perm);
    return seen.size === n && perm.every((r, g) => r < n && r !== g);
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

  async function createRoom(title, names, forbidden, noMutual) {
    const perm = drawNames(names.length, forbidden, noMutual);
    if (!perm) return null;

    const id = toB64(randomBytes(9));
    const revealKey = randomBytes(16);
    const personKeys = names.map(() => randomBytes(16));
    const sealedPicks = await Promise.all(
      perm.map((recipient, giver) => seal(personKeys[giver], new Uint8Array([recipient]))),
    );
    const sealedAll = await seal(revealKey, new Uint8Array(perm));

    const packed = encodeRoom({
      v: 1,
      i: id,
      t: title,
      n: names,
      c: sealedPicks.map(toB64),
      a: toB64(sealedAll),
    });
    const roomUrl = baseUrl() + '#r=' + packed;

    return {
      id,
      title,
      created: Date.now(),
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

  function copyButton(label, text, extraClass) {
    const button = h('button', {
      class: 'btn sm ' + (extraClass || 'ghost'),
      type: 'button',
      onclick: async () => {
        await copyText(typeof text === 'function' ? text() : text);
        button.textContent = 'Copied';
        setTimeout(() => (button.textContent = label), 1400);
      },
    }, label);
    return button;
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
    const svg = s('svg', {
      viewBox: `0 0 ${size} ${size}`,
      role: 'img',
      'aria-label': perm ? 'Who gives to whom' : 'Participants',
    });
    if (decor) svg.classList.add('decor');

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
      const anchor = Math.abs(cos) < 0.35 ? 'middle' : cos > 0 ? 'start' : 'end';
      const label = s('text', {
        x: (center + (ringR + nodeR + 16) * cos).toFixed(1),
        y: (center + (ringR + nodeR + 16) * sin + (Math.abs(cos) < 0.35 ? (sin > 0 ? 22 : -4) : 9)).toFixed(1),
        'text-anchor': anchor,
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
    const decorPerm = [3, 4, 5, 6, 0, 1, 2];
    const art = h('div', { class: 'hero-art', 'aria-hidden': 'true' },
      graph(new Array(7).fill(''), decorPerm, true));

    show(
      h('section', { class: 'hero' },
        art,
        h('h1', {}, 'Secret', h('br'), 'Santa'),
        h('p', { class: 'lede' }, 'Add the names, set who must not draw whom, and hand out private links.'),
        h('a', { class: 'btn', href: '#new' }, 'Create a room'),
      ),
      rooms.length > 0 && h('section', {},
        h('h3', {}, 'Your rooms'),
        h('ul', { class: 'list' }, rooms.map((room) =>
          h('li', {},
            h('a', { class: 'room', href: '#admin=' + room.id }, room.title),
            h('span', { class: 'muted small' }, room.personal.length + ' people'),
          ))),
      ),
      h('section', {},
        h('h3', {}, 'How it works'),
        h('ol', { class: 'steps' },
          h('li', {}, 'The draw happens in your browser and is never shown to you.'),
          h('li', {}, 'Each person gets their own link. Only that link can decrypt their pick.'),
          h('li', {}, 'Everyone guesses who gives to whom in the shared room.'),
          h('li', {}, 'After the gifts, you post the reveal link: the full graph and the scores.'),
        ),
      ),
    );
  }

  // ---------- Create ----------

  const draft = { title: '', names: [], rules: [], noMutual: false, error: '' };

  function viewNew() {
    const titleInput = h('input', {
      type: 'text',
      placeholder: 'Christmas 2026',
      maxlength: 60,
      value: draft.title,
      oninput: (e) => (draft.title = e.target.value),
    });

    const nameInput = h('input', {
      type: 'text',
      placeholder: 'Name',
      maxlength: 200,
      enterkeyhint: 'done',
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
          draft.error = `"${name}" is already on the list. Names must be different.`;
          continue;
        }
        draft.names.push(name);
      }
      viewNew();
      app.querySelector('[data-name-input]')?.focus();
    }
    nameInput.setAttribute('data-name-input', '');

    function removeName(index) {
      draft.names.splice(index, 1);
      draft.rules = draft.rules
        .filter((r) => r.g !== index && r.r !== index)
        .map((r) => ({ g: r.g > index ? r.g - 1 : r.g, r: r.r > index ? r.r - 1 : r.r }));
      draft.error = '';
      viewNew();
    }

    const option = (value, label) => h('option', { value }, label);
    const giverSelect = h('select', { 'aria-label': 'Giver' },
      draft.names.map((name, i) => option(i, name)));
    const recipientSelect = h('select', { 'aria-label': 'Recipient' },
      draft.names.map((name, i) => option(i, name)));
    if (draft.names.length > 1) recipientSelect.value = '1';
    const bothWays = h('input', { type: 'checkbox' });

    function addRule() {
      const g = Number(giverSelect.value);
      const r = Number(recipientSelect.value);
      draft.error = '';
      if (g === r) {
        draft.error = 'Nobody draws themselves anyway.';
      } else {
        const pairs = bothWays.checked ? [[g, r], [r, g]] : [[g, r]];
        for (const [a, b] of pairs) {
          if (!draft.rules.some((x) => x.g === a && x.r === b)) draft.rules.push({ g: a, r: b });
        }
      }
      viewNew();
    }

    async function submit() {
      const title = draft.title.trim() || 'Secret Santa';
      if (draft.names.length < 3) {
        draft.error = 'Add at least 3 people.';
        return viewNew();
      }
      const forbidden = new Set(draft.rules.map((r) => r.g + '>' + r.r));
      const room = await createRoom(title, draft.names, forbidden, draft.noMutual);
      if (!room) {
        draft.error = 'No draw fits these rules. Remove a restriction and try again.';
        return viewNew();
      }
      store.set('rooms', [room, ...store.get('rooms', [])]);
      Object.assign(draft, { title: '', names: [], rules: [], noMutual: false, error: '' });
      location.hash = 'admin=' + room.id;
    }

    show(
      h('section', {},
        h('div', { class: 'eyebrow' }, 'New room'),
        h('h2', {}, 'Who is playing?'),
      ),
      h('section', {},
        h('label', { class: 'field' }, h('span', {}, 'Room name'), titleInput),
        h('div', { class: 'label' }, 'People'),
        h('div', { class: 'row' },
          h('div', { class: 'grow' }, nameInput),
          h('button', { class: 'btn sm ghost', type: 'button', onclick: addNames }, 'Add'),
        ),
        draft.names.length > 0 && h('ul', { class: 'list' }, draft.names.map((name, i) =>
          h('li', {},
            h('span', {}, name),
            h('button', { class: 'x', type: 'button', 'aria-label': 'Remove ' + name, onclick: () => removeName(i) }, '×'),
          ))),
      ),
      draft.names.length >= 3 && h('section', {},
        h('h3', {}, 'Restrictions'),
        h('p', { class: 'muted small' }, 'Optional. Pick who must not draw whom.'),
        h('div', { class: 'quiz-row' },
          giverSelect,
          h('span', { class: 'arrow' }, '→'),
          recipientSelect,
        ),
        h('label', { class: 'check' }, bothWays, h('span', {}, 'Block both directions')),
        h('div', { class: 'actions' },
          h('button', { class: 'btn sm ghost', type: 'button', onclick: addRule }, 'Add restriction'),
        ),
        draft.rules.length > 0 && h('ul', { class: 'list' }, draft.rules.map((rule, i) =>
          h('li', {},
            h('span', {}, draft.names[rule.g], h('span', { class: 'arrow' }, '↛'), draft.names[rule.r]),
            h('button', {
              class: 'x',
              type: 'button',
              'aria-label': 'Remove restriction',
              onclick: () => {
                draft.rules.splice(i, 1);
                draft.error = '';
                viewNew();
              },
            }, '×'),
          ))),
        h('label', { class: 'check' },
          h('input', {
            type: 'checkbox',
            checked: draft.noMutual,
            onchange: (e) => (draft.noMutual = e.target.checked),
          }),
          h('span', {}, 'No swaps: two people never draw each other'),
        ),
      ),
      h('section', {},
        h('button', { class: 'btn', type: 'button', onclick: submit }, 'Draw names'),
        draft.error && h('p', { class: 'error', role: 'alert' }, draft.error),
      ),
    );
  }

  // ---------- Organizer ----------

  function viewAdmin(id) {
    const rooms = store.get('rooms', []);
    const room = rooms.find((x) => x.id === id);
    if (!room) return viewMissing('This room is not saved on this device.');

    const canShare = typeof navigator.share === 'function';
    const revealSlot = h('div', {});
    const lazySlot = h('div', {});

    show(
      h('section', {},
        h('div', { class: 'eyebrow' }, 'Drawn and sealed'),
        h('h2', {}, room.title),
      ),
      h('section', {},
        h('h3', {}, '1. Private links'),
        h('p', { class: 'muted small' },
          'Send each link in a private message, yours included. A link decrypts one pick only. ' +
          'You hold all of them, so opening someone else’s is on your conscience.'),
        h('ul', { class: 'list' }, room.personal.map((person) =>
          h('li', {},
            h('span', {}, person.name),
            h('span', { class: 'row' },
              canShare && h('button', {
                class: 'btn sm ghost',
                type: 'button',
                onclick: () => navigator.share({
                  title: room.title,
                  text: `${person.name}, your Secret Santa link:`,
                  url: person.url,
                }).catch(() => {}),
              }, 'Share'),
              copyButton('Copy', person.url),
            ),
          ))),
      ),
      h('section', {},
        h('h3', {}, '2. Room link for the group chat'),
        h('p', { class: 'muted small' }, 'Shows who is playing and lets everyone guess who gives to whom. Reveals nothing.'),
        h('div', { class: 'actions' },
          copyButton('Copy room link', room.room, ' '),
          h('a', { class: 'btn sm ghost', href: room.room }, 'Open room'),
        ),
      ),
      h('section', {},
        h('h3', {}, '3. After the gifts'),
        h('p', { class: 'muted small' }, 'The reveal link opens the full graph and scores everyone’s guesses. Post it when the gifts are given.'),
        revealSlot,
      ),
      h('section', {},
        h('h3', {}, 'One link for everyone'),
        h('p', { class: 'muted small' },
          'Honor system: everyone taps their own name. Anyone can tap any name, so use it only if you trust the group.'),
        lazySlot,
      ),
      h('section', {},
        h('button', {
          class: 'link-btn',
          type: 'button',
          onclick: () => {
            if (!confirm('Remove this room from this device? The links you already sent keep working.')) return;
            store.set('rooms', rooms.filter((x) => x.id !== id));
            location.hash = '';
          },
        }, 'Remove room from this device'),
      ),
    );

    revealSlot.append(h('button', {
      class: 'btn sm ghost',
      type: 'button',
      onclick: () => revealSlot.replaceChildren(h('div', { class: 'actions' }, copyButton('Copy reveal link', room.reveal))),
    }, 'Get reveal link'));
    lazySlot.append(h('button', {
      class: 'btn sm ghost',
      type: 'button',
      onclick: () => lazySlot.replaceChildren(h('div', { class: 'actions' }, copyButton('Copy shared link', room.pick))),
    }, 'Get shared link'));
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

  function roomHeader(room, eyebrow) {
    return h('section', {},
      h('div', { class: 'eyebrow' }, eyebrow),
      h('h2', {}, room.t),
    );
  }

  // Drop the key from the address bar so the pick cannot be reopened from it.
  function stripKey(packed) {
    history.replaceState(null, '', location.pathname + location.search + '#r=' + packed);
  }

  function viewPick(room, packed, giver, loadRecipient) {
    const seenKey = `seen.${room.i}.${giver}`;
    const name = room.n[giver];

    if (store.get(seenKey, false)) {
      return show(
        roomHeader(room, 'Private link'),
        h('section', {},
          h('h3', {}, 'Already opened'),
          h('p', {}, `${name}’s pick was opened on this device and is now closed.`),
          h('div', { class: 'actions' }, h('a', { class: 'btn ghost', href: '#r=' + packed }, 'Go to the room')),
        ),
      );
    }

    const slot = h('section', {});
    slot.append(
      h('h3', {}, 'For ' + name + ' only'),
      h('p', {}, `If you are not ${name}, close this page. The pick is shown once on this device.`),
      holdButton('Hold to open', async () => {
        let recipient;
        try {
          recipient = await loadRecipient();
        } catch {
          return slot.replaceChildren(h('p', { class: 'error' }, 'This link is damaged. Ask the organizer for a new one.'));
        }
        store.set(seenKey, true);
        store.set('me.' + room.i, giver);
        stripKey(packed);
        slot.replaceChildren(
          h('h3', {}, name + ', you give a gift to'),
          h('div', { class: 'pick' }, room.n[recipient]),
          h('p', { class: 'muted small' }, 'Remember it. Once you leave, this device will not show it again.'),
          h('div', { class: 'actions' },
            h('button', { class: 'btn', type: 'button', onclick: () => route() }, 'Got it, hide'),
          ),
        );
      }),
    );
    show(roomHeader(room, 'Private link'), slot);
  }

  function viewChoose(room, packed, perm) {
    show(
      roomHeader(room, 'Shared link'),
      h('section', {},
        h('h3', {}, 'Who are you?'),
        h('p', { class: 'muted small' }, 'Tap your own name only.'),
        h('div', { class: 'who' }, room.n.map((name, i) =>
          h('button', {
            type: 'button',
            disabled: store.get(`seen.${room.i}.${i}`, false),
            onclick: () => viewPick(room, packed, i, async () => perm[i]),
          }, name))),
      ),
    );
  }

  function quizSection(room) {
    const n = room.n.length;
    const me = store.get('me.' + room.i, -1);
    const saved = store.get('guess.' + room.i, []);
    const guesses = Array.from({ length: n }, (_, i) => (Number.isInteger(saved[i]) ? saved[i] : -1));
    const status = h('p', { class: 'muted small' }, 'Saved on this device. Scored when the reveal link is opened here.');

    return h('section', {},
      h('h3', {}, 'Guess who gives to whom'),
      room.n.map((name, g) => {
        if (g === me) return null;
        const select = h('select', {
          'aria-label': name + ' gives to',
          onchange: (e) => {
            guesses[g] = Number(e.target.value);
            store.set('guess.' + room.i, guesses);
            status.textContent = 'Saved.';
          },
        },
          h('option', { value: -1 }, 'no guess'),
          room.n.map((other, r) => (r === g ? null : h('option', { value: r }, other))),
        );
        select.value = String(guesses[g]);
        return h('div', { class: 'quiz-row' },
          h('span', { class: 'giver' }, name),
          h('span', { class: 'arrow' }, '→'),
          select,
        );
      }),
      status,
    );
  }

  function viewSealed(room) {
    show(
      roomHeader(room, 'Room · ' + room.n.length + ' people'),
      h('section', {},
        h('h3', {}, 'Sealed'),
        h('p', { class: 'muted small' }, 'Open your private link to see your pick. The arrows appear when the organizer posts the reveal link.'),
        graph(room.n, null),
      ),
      quizSection(room),
    );
  }

  function viewRevealed(room, perm) {
    const n = room.n.length;
    const me = store.get('me.' + room.i, -1);
    const guesses = store.get('guess.' + room.i, []);
    const scored = [];
    for (let g = 0; g < n; g++) {
      if (g !== me && Number.isInteger(guesses[g]) && guesses[g] >= 0) scored.push(g);
    }
    const hits = scored.filter((g) => guesses[g] === perm[g]).length;
    const summary = `Secret Santa "${room.t}": I guessed ${hits} of ${scored.length}.`;

    show(
      roomHeader(room, 'Revealed'),
      h('section', {},
        h('h3', {}, 'Who gave to whom'),
        graph(room.n, perm),
      ),
      scored.length > 0 && h('section', {},
        h('h3', {}, 'Your guesses'),
        h('div', { class: 'score' }, hits, h('small', {}, ' of ' + scored.length)),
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
        h('div', { class: 'actions' }, copyButton('Copy my score', summary)),
      ),
      h('section', {},
        h('h3', {}, 'Full list'),
        h('ul', { class: 'list' }, room.n.map((name, g) =>
          h('li', {}, h('span', {}, name, h('span', { class: 'arrow' }, '→'), room.n[perm[g]])))),
      ),
    );
  }

  function viewRevealGate(room, packed, perm) {
    show(
      roomHeader(room, 'Reveal link'),
      h('section', {},
        h('h3', {}, 'Spoiler ahead'),
        h('p', {}, 'This opens the whole draw: every giver and every recipient. Your guesses lock in.'),
        holdButton('Hold to reveal everything', () => {
          store.set('revealed.' + room.i, perm);
          stripKey(packed);
          viewRevealed(room, perm);
        }),
        h('div', { class: 'actions' }, h('a', { class: 'btn ghost', href: '#r=' + packed }, 'Not yet')),
      ),
    );
  }

  function viewMissing(text) {
    show(
      h('section', {},
        h('div', { class: 'eyebrow' }, 'Nothing here'),
        h('h2', {}, text),
        h('div', { class: 'actions' }, h('a', { class: 'btn', href: '#' }, 'Home')),
      ),
    );
  }

  async function viewRoom(params) {
    const packed = params.get('r');
    let room;
    try {
      room = decodeRoom(packed);
    } catch {
      return viewMissing('This link is damaged.');
    }
    const n = room.n.length;

    const stored = store.get('revealed.' + room.i, null);
    if (validPerm(stored, n)) return viewRevealed(room, stored);

    if (params.has('p')) {
      const [indexText, keyText] = params.get('p').split('.');
      const giver = Number(indexText);
      if (!Number.isInteger(giver) || giver < 0 || giver >= n || !keyText) {
        return viewMissing('This link is damaged.');
      }
      return viewPick(room, packed, giver, async () => {
        const plain = await unseal(fromB64(keyText), fromB64(room.c[giver]));
        if (plain.length !== 1 || plain[0] >= n || plain[0] === giver) throw new Error('Bad pick');
        return plain[0];
      });
    }

    if (params.has('k')) {
      let perm;
      try {
        perm = Array.from(await unseal(fromB64(params.get('k')), fromB64(room.a)));
        if (!validPerm(perm, n)) throw new Error('Bad draw');
      } catch {
        return viewMissing('This link is damaged.');
      }
      return params.has('pick') ? viewChoose(room, packed, perm) : viewRevealGate(room, packed, perm);
    }

    viewSealed(room);
  }

  // ---------- Router ----------

  function route() {
    const hash = location.hash.slice(1);
    const params = new URLSearchParams(hash);
    if (params.has('r')) return viewRoom(params);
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
