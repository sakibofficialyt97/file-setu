'use strict';
/* File Setu: direct device-to-device file transfer over WebRTC.
   Public MQTT brokers only introduce the two devices. What passes through them is
   encrypted with a key made from the room code, so they cannot read or alter it.
   All brokers are used at once: the app works as long as any one of them does. */

// If a direct link is impossible on some networks, add a TURN relay here, e.g.
// { urls: 'turn:HOST:3478', username: '...', credential: '...' }
const ICE_SERVERS = [
  { urls: ['stun:stun.l.google.com:19302', 'stun:stun.cloudflare.com:3478'] },
];
const BROKERS = [
  'wss://broker.hivemq.com:8884/mqtt',
  'wss://broker.emqx.io:8084/mqtt',
  'wss://test.mosquitto.org:8081/mqtt',
];

const HEADER = 12;                    // u32 transfer id + f64 offset
const CHUNK = 65536 - HEADER;
const BLOCK = 256 * 1024;             // files travel, are written and resume in blocks
const LANES = 4, FAR_LANES = 16;       // parallel connections. Over a long distance each one is held back by
const FAR = 0.08;                     // every lost packet, so past this round trip (seconds) more are used
const WINDOW = 256;                   // most blocks sent but not yet on the other disk
const HIGH = 512 * 1024, LOW = 128 * 1024;   // small, so a slow lane never hoards the last blocks
const ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

const $ = id => document.getElementById(id);
const sleep = ms => new Promise(r => setTimeout(r, ms));
const hex = n => [...crypto.getRandomValues(new Uint8Array(n))].map(b => b.toString(16).padStart(2, '0')).join('');
const store = (area, key, make) => {
  try { let v = area.getItem(key); if (!v) area.setItem(key, v = make()); return v; } catch { return make(); }
};
const isLocal = !/^https?:$/.test(location.protocol) || /^(localhost|127\.)/.test(location.hostname);

/* ---------- room code ---------- */
const newCode = () => [...crypto.getRandomValues(new Uint8Array(8))].map(b => ALPHABET[b & 31]).join('');
const showCode = c => c.slice(0, 4) + '-' + c.slice(4);
function parseCode(text) {
  const tail = text.includes('#') ? text.slice(text.lastIndexOf('#') + 1) : text;
  const c = tail.toUpperCase().replace(/[\s-]/g, '');
  return c.length === 8 && [...c].every(x => ALPHABET.includes(x)) ? c : null;
}

const hashCode = parseCode(location.hash.slice(1) || '');
const role = hashCode ? 'guest' : 'host';
const code = hashCode || store(localStorage, 'fs-code', newCode);
const cid = store(sessionStorage, 'fs-cid', () => hex(8));    // survives a reload of this tab
const pageId = hex(8);                                        // does not
const pageStart = Date.now();

let aesKey, hostId, myId;
async function deriveKeys() {
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(code), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', hash: 'SHA-256', salt: new TextEncoder().encode('file-setu-v1'), iterations: 300000 }, base, 384);
  aesKey = await crypto.subtle.importKey('raw', bits.slice(0, 32), 'AES-GCM', false, ['encrypt', 'decrypt']);
  hostId = 'fs' + [...new Uint8Array(bits, 32)].map(b => b.toString(16).padStart(2, '0')).join('');
  myId = role === 'host' ? hostId : 'fsg' + cid + pageId;
}
const b64 = u8 => { let s = ''; for (const b of u8) s += String.fromCharCode(b); return btoa(s); };
async function seal(obj) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, aesKey, new TextEncoder().encode(JSON.stringify(obj)));
  return b64(iv) + '.' + b64(new Uint8Array(ct));
}
async function unseal(text) {
  const [iv, ct] = text.split('.').map(p => Uint8Array.from(atob(p), c => c.charCodeAt(0)));
  return JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, aesKey, ct)));
}

/* ---------- signalling ---------- */
const enc = new TextEncoder(), dec = new TextDecoder();
const mqttStr = t => { const b = enc.encode(t); return [b.length >> 8, b.length & 255, ...b]; };
function packet(head, body) {
  const len = []; let n = body.length;
  do { const d = n & 127; n >>= 7; len.push(n ? d | 128 : d); } while (n);
  return new Uint8Array([head, ...len, ...body]);
}
const topicOf = id => 'file-setu/v1/' + id;

class Broker {
  constructor(url) { this.url = url; this.ready = false; this.tries = 0; this.open(); }
  open() {
    let buf = new Uint8Array(0);
    const w = this.ws = new WebSocket(this.url, 'mqtt');
    w.binaryType = 'arraybuffer';
    this.last = Date.now();
    w.onopen = () => w.send(packet(0x10, [...mqttStr('MQTT'), 4, 2, 0, 60, ...mqttStr('fs' + hex(9))]));
    w.onmessage = e => {
      this.last = Date.now();
      const add = new Uint8Array(e.data), all = new Uint8Array(buf.length + add.length);
      all.set(buf); all.set(add, buf.length); buf = all;
      for (;;) {                           // a frame may hold several packets, or part of one
        let i = 1, len = 0, shift = 0, b;
        do { if (i >= buf.length) return; b = buf[i++]; len += (b & 127) << shift; shift += 7; } while (b & 128);
        if (buf.length < i + len) return;
        const type = buf[0] >> 4, body = buf.subarray(i, i + len);
        buf = buf.slice(i + len);
        if (type === 2) { if (body[1]) w.close(); else w.send(packet(0x82, [0, 1, ...mqttStr(topicOf(myId)), 0])); }
        else if (type === 9) { this.ready = true; this.tries = 0; onBroker(this); }
        else if (type === 3) receive(dec.decode(body.subarray(2 + (body[0] << 8 | body[1]))));
      }
    };
    w.onclose = () => {
      this.ready = false; refresh();
      if (!stoodDown) setTimeout(() => this.open(), Math.min(30000, 2000 * 2 ** this.tries++));
    };
  }
  publish(topic, text) { if (this.ready && this.ws.readyState === 1) this.ws.send(packet(0x30, [...mqttStr(topic), ...enc.encode(text)])); }
  beat() {
    if (this.ready && Date.now() - this.last > 70000) this.ws.close();
    else if (this.ready) this.ws.send(new Uint8Array([0xC0, 0]));
  }
}
let brokers = [], stoodDown = false, inChain = Promise.resolve();
const sigOpen = () => brokers.some(b => b.ready);
setInterval(() => brokers.forEach(b => b.beat()), 30000);

async function signal(type, dst, obj) {
  try {
    const text = await seal({ type, src: myId, m: obj });
    for (const b of brokers) b.publish(topicOf(dst), text);
  } catch (err) { console.error(err); }
}
const seen = new Set();
function receive(text) {                   // the same message arrives once per broker
  if (text.length > 100000) return;
  const key = text.slice(0, 16);
  if (seen.has(key)) return;
  seen.add(key);
  if (seen.size > 500) seen.delete(seen.values().next().value);
  inChain = inChain.then(async () => {
    const { type, src, m } = await unseal(text);
    await onSignal(type, src, m);
  }).catch(err => console.warn('signal ignored', err));
}
function onBroker() {
  refresh();
  if (role === 'host') signal('HOST', hostId, { page: pageId, start: pageStart });
  else attempt();
}
function standDown() {                     // the same code was opened somewhere newer
  stoodDown = true;
  brokers.forEach(b => { b.ready = false; b.ws.close(); });
  refresh();
  setHint('এই কোড অন্য ট্যাব বা ডিভাইসে খোলা হয়েছে। এখানে ব্যবহার করতে পেজটা রিলোড করুন।');
}

/* ---------- peer connection ---------- */
let conn = null, attemptNo = Date.now(), hostAway = false, iceFails = 0, peerPage = null, peerName = '';
const isUp = () => !!(conn && conn.up);

function makeConn(remoteId, remoteCid, att) {
  const pc = new RTCPeerConnection({ iceServers: ICE_SERVERS });
  const c = { pc, remoteId, remoteCid, att, up: false, dead: false, answered: false, seen: Date.now(), early: [], ctl: null, data: null, lanes: [], extra: [] };
  pc.onicecandidate = e => { if (e.candidate && !c.dead) signal('CANDIDATE', remoteId, { cid, att, cand: e.candidate.toJSON() }); };
  pc.onconnectionstatechange = () => { if (pc.connectionState === 'failed') drop(c); };
  return c;
}
function adopt(c, ch) {
  if (ch.label === 'ctl') {
    c.ctl = ch;
    ch.onmessage = e => { c.seen = Date.now(); if (c === conn) onControl(c, JSON.parse(e.data)); };
  } else if (ch.label === 'data') {
    c.data = ch;
    addLane(c, ch);
  } else return;
  const ready = () => {
    if (c.dead || c.ctl?.readyState !== 'open' || c.data?.readyState !== 'open' || c.greeted) return;
    c.greeted = true;
    send(c, { t: 'hello', page: pageId, device: deviceName() });
  };
  ch.onopen = ready;
  ch.onclose = () => drop(c);
  ready();
}
const send = (c, m) => { if (c && !c.dead && c.ctl?.readyState === 'open') c.ctl.send(JSON.stringify(m)); };

/* A lane is one data channel carrying file blocks. Lane 0 lives in the main connection;
   the others get connections of their own, arranged over the control channel. */
function addLane(c, ch) {
  const lane = { ch, busy: false, dead: false, wake: null, partial: new Map() };
  ch.binaryType = 'arraybuffer';
  ch.bufferedAmountLowThreshold = LOW;
  ch.onbufferedamountlow = () => lane.wake?.();
  ch.onmessage = e => { c.seen = Date.now(); if (c === conn) onChunk(lane, e.data); };
  c.lanes.push(lane);
  return lane;
}
function closeLane(c, lane) {
  if (lane.dead) return;
  lane.dead = true; lane.wake?.(); lane.partial.clear();
  c.lanes = c.lanes.filter(l => l !== lane);
  for (const t of transfers.values())      // its unconfirmed blocks go out again on another lane
    if (t.flying) for (const [b, l] of t.flying) if (l === lane) { t.flying.delete(b); t.todo.push(b); }
  kick(c);
}
function extraLane(c, i) {
  const pc = c.extra[i] = new RTCPeerConnection({ iceServers: ICE_SERVERS });
  pc.early = [];
  pc.onicecandidate = e => { if (e.candidate) send(c, { t: 'lane', i, cand: e.candidate.toJSON() }); };
  const use = ch => {
    const lane = addLane(c, ch);
    ch.onopen = () => kick(c);
    ch.onclose = () => closeLane(c, lane);
    pc.onconnectionstatechange = () => { if (pc.connectionState === 'failed') { closeLane(c, lane); pc.close(); } };
  };
  if (role === 'guest') use(pc.createDataChannel('data')); else pc.ondatachannel = e => { use(e.channel); kick(c); };
  return pc;
}
async function route(c) {                  // round trip, and whether the path stays inside one local network
  const all = await c.pc.getStats();
  const pair = [...all.values()].find(x => x.type === 'candidate-pair' && x.nominated && x.state === 'succeeded');
  const far = pair && all.get(pair.remoteCandidateId), at = far?.address || '';
  const local = far?.candidateType === 'host' && (!at || at.endsWith('.local') || at.startsWith('192.168.'));
  return { rtt: pair?.currentRoundTripTime || 0, path: local ? 'local' : /srflx|relay/.test(far?.candidateType) ? 'internet' : '' };
}
async function findPath(c) {               // the answer can take a moment to settle after connecting
  for (let i = 0; i < 10 && !c.dead && !c.path; i++) { c.path = (await route(c)).path; refresh(); await sleep(1000); }
}
async function openLanes(c) {
  const count = (await route(c)).rtt > FAR ? FAR_LANES : LANES;
  for (let i = 1; i < count && !c.dead; i++) {
    const pc = extraLane(c, i);
    await pc.setLocalDescription();
    send(c, { t: 'lane', i, sdp: pc.localDescription.sdp });
  }
}
async function onLane(c, m) {
  if (!(m.i >= 1 && m.i < FAR_LANES)) return;
  let pc = c.extra[m.i];
  if (m.sdp) {
    if (role === 'host') { if (pc) return; pc = extraLane(c, m.i); }
    await pc.setRemoteDescription({ type: role === 'host' ? 'offer' : 'answer', sdp: m.sdp });
    if (role === 'host') { await pc.setLocalDescription(); send(c, { t: 'lane', i: m.i, sdp: pc.localDescription.sdp }); }
    for (const x of pc.early.splice(0)) await pc.addIceCandidate(x);
  } else if (m.cand && pc) {
    if (pc.remoteDescription) await pc.addIceCandidate(m.cand); else pc.early.push(m.cand);
  }
}

function drop(c) {
  if (!c || c.dead) return;
  c.dead = true;
  const wasUp = c.up;
  c.up = false;
  for (const l of c.lanes) { l.dead = true; l.wake?.(); }
  for (const pc of [c.pc, ...c.extra]) try { pc?.close(); } catch {}
  if (c !== conn) return;
  conn = null;
  if (c.answered && !wasUp) iceFails++;
  for (const t of transfers.values()) if (!t.over) { t.state = 'paused'; paint(t); }
  refresh();
  if (role === 'guest') setTimeout(attempt, wasUp ? 500 : 3000);
}

async function attempt() {                 // the guest always calls the host
  if (role !== 'guest' || conn || !sigOpen()) return;
  const c = conn = makeConn(hostId, null, ++attemptNo);
  adopt(c, c.pc.createDataChannel('ctl'));
  adopt(c, c.pc.createDataChannel('data'));
  refresh();
  try {
    await c.pc.setLocalDescription();
    signal('OFFER', hostId, { cid, att: c.att, sdp: c.pc.localDescription.sdp });
  } catch (err) { console.error(err); return drop(c); }
  await sleep(6000);
  if (!c.answered) { if (c === conn) hostAway = true; return drop(c); }   // not there yet: ask again
  await sleep(20000);
  if (!c.up) drop(c);
}

const strays = new Map();                  // candidates that overtook their offer
async function onSignal(type, src, m) {
  if (type === 'HOST') {
    if (role === 'host' && m.page !== pageId && (m.start > pageStart || (m.start === pageStart && m.page > pageId)) && !isUp()) standDown();
    return;
  }
  if (type === 'OFFER' && role === 'host') {
    if (conn && conn.remoteCid !== m.cid && conn.up) return signal('ANSWER', src, { att: m.att, busy: true });
    if (conn && conn.remoteCid === m.cid && m.att <= conn.att) return;
    if (conn) drop(conn);
    const early = strays.get(src + m.att) || []; strays.clear();
    const c = conn = makeConn(src, m.cid, m.att);
    c.answered = true;
    c.pc.ondatachannel = e => adopt(c, e.channel);
    refresh();
    await c.pc.setRemoteDescription({ type: 'offer', sdp: m.sdp });
    for (const x of early) await c.pc.addIceCandidate(x);
    await c.pc.setLocalDescription();
    signal('ANSWER', src, { att: m.att, sdp: c.pc.localDescription.sdp });
    setTimeout(() => { if (!c.up) drop(c); }, 26000);
    return;
  }
  if (type === 'CANDIDATE' && role === 'host' && !(conn && conn.att === m.att && conn.remoteId === src)) {
    if (strays.size > 20) strays.clear();
    strays.set(src + m.att, [...(strays.get(src + m.att) || []), m.cand]);
    return;
  }
  const c = conn;
  if (!c || c.dead || c.att !== m.att || src !== c.remoteId) return;
  if (type === 'ANSWER' && role === 'guest' && !c.answered) {
    if (m.busy) { setHint('বন্ধু এখন অন্য একজনের সাথে যুক্ত আছে। একটু পরে নিজে থেকেই আবার চেষ্টা হবে।'); return; }
    c.answered = true; hostAway = false; refresh();
    await c.pc.setRemoteDescription({ type: 'answer', sdp: m.sdp });
    for (const x of c.early.splice(0)) await c.pc.addIceCandidate(x);
  } else if (type === 'CANDIDATE') {
    if (c.pc.remoteDescription) await c.pc.addIceCandidate(m.cand); else c.early.push(m.cand);
  }
}
setInterval(() => {
  if (!isUp()) return;
  send(conn, { t: 'ping' });
  if (Date.now() - conn.seen > 20000) drop(conn);
}, 4000);

/* ---------- transfers ---------- */
const transfers = new Map();               // id -> transfer, both directions

function addFiles(files) {
  for (const file of files) {
    let id; do id = crypto.getRandomValues(new Uint32Array(1))[0]; while (transfers.has(id));
    const t = { id, dir: 'out', file, name: file.name, size: file.size, moved: 0, todo: [], flying: new Map(), state: 'waiting', over: false };
    transfers.set(id, t); addRow(t);
    if (isUp()) offer(conn, t);
  }
}
const offer = (c, t) => { t.state = 'waiting'; send(c, { t: 'offer', id: t.id, name: t.name, size: t.size, mime: t.file.type }); paint(t); };

function onControl(c, m) {
  const t = transfers.get(m.id);
  switch (m.t) {
    case 'hello':
      if (peerPage && peerPage !== m.page)   // the other side reloaded: its unfinished files are gone
        for (const x of transfers.values()) if (x.dir === 'in' && !x.over) finish(x, 'failed', 'বন্ধুর পেজ রিলোড হয়েছে। ফাইলটা আবার পাঠাতে বলুন।');
      peerPage = m.page; peerName = String(m.device || '').slice(0, 20);
      c.up = true; iceFails = 0; hostAway = false; setHint(''); refresh(); keepAwake();
      findPath(c).catch(() => {});
      for (const x of transfers.values()) if (x.dir === 'out' && !x.over) offer(c, x);
      if (role === 'guest' && !c.extra.length) openLanes(c).catch(console.error);
      break;
    case 'lane': onLane(c, m).catch(console.error); break;
    case 'offer': onOffer(c, m); break;
    case 'accept':
      if (t?.dir === 'out' && !t.over) { startSending(t, m.have); kick(c); }
      break;
    case 'ack': if (t?.dir === 'out' && !t.over) { if (t.flying.delete(m.b)) t.moved += blockLen(t, m.b); paint(t); kick(c); } break;
    case 'done': if (t?.dir === 'out' && !t.over) { t.moved = t.size; finish(t, 'done'); } break;
    case 'cancel':
      if (t && !t.over) finish(t, 'failed', m.why === 'space' ? 'বন্ধুর ডিভাইসে যথেষ্ট জায়গা নেই।' : m.why === 'read' ? 'বন্ধুর ডিভাইস ফাইলটা পড়তে পারেনি।' : 'বন্ধু বাতিল করেছে।');
      break;
  }
}

const blockLen = (t, b) => Math.min(BLOCK, t.size - b * BLOCK);
function startSending(t, have) {           // `have`: a bitmap of blocks the receiver already holds
  const bits = Uint8Array.from(atob(have), x => x.charCodeAt(0));
  t.todo = []; t.flying = new Map(); t.moved = 0;
  for (let b = Math.ceil(t.size / BLOCK) - 1; b >= 0; b--)
    if (bits[b >> 3] >> (b & 7) & 1) t.moved += blockLen(t, b); else t.todo.push(b);
  t.state = 'ready'; paint(t);
}
function nextBlock(lane) {
  let flying = 0, pick = null;
  for (const t of transfers.values()) {
    if (t.dir !== 'out' || t.over || (t.state !== 'ready' && t.state !== 'moving')) continue;
    flying += t.flying.size;
    if (!pick && t.todo.length) pick = t;
  }
  if (!pick || flying >= WINDOW) return null;
  const b = pick.todo.pop();
  pick.flying.set(b, lane);
  if (pick.state === 'ready') { pick.state = 'moving'; paint(pick); }
  return [pick, b];
}
function kick(c) { if (c === conn && c.up) for (const l of c.lanes) if (!l.busy && l.ch.readyState === 'open') runLane(c, l); }
async function runLane(c, lane) {
  lane.busy = true;
  let job;
  while (!lane.dead && (job = nextBlock(lane))) {
    const [t, b] = job;
    try { await sendBlock(lane, t, b); }
    catch (err) {
      if (lane.dead || c.dead) break;
      console.error(err);
      if (lane.ch.readyState !== 'open') { closeLane(c, lane); break; }
      if (!t.over) { send(c, { t: 'cancel', id: t.id, why: 'read' }); finish(t, 'failed', 'ফাইলটা পড়া যাচ্ছে না। আবার বাছাই করুন।'); }
    }
  }
  lane.busy = false;
}
async function sendBlock(lane, t, b) {
  const at = b * BLOCK, len = blockLen(t, b);
  const block = new Uint8Array(await t.file.slice(at, at + len).arrayBuffer());
  if (block.length !== len) throw new Error('file changed while sending');
  for (let p = 0; p < len; p += CHUNK) {
    while (!lane.dead && !t.over && lane.ch.bufferedAmount > HIGH) await new Promise(r => { lane.wake = r; });
    if (lane.dead || t.over) return;
    const part = block.subarray(p, p + CHUNK), frame = new Uint8Array(HEADER + part.length), v = new DataView(frame.buffer);
    v.setUint32(0, t.id); v.setFloat64(4, at + p);
    frame.set(part, HEADER);
    lane.ch.send(frame);
  }
}

async function onOffer(c, m) {
  let t = transfers.get(m.id);
  if (t && t.dir !== 'in') return;
  if (!t) {
    if (!Number.isSafeInteger(m.size) || m.size < 0) return;
    t = { id: m.id, dir: 'in', name: String(m.name).slice(0, 255) || 'file', size: m.size, mime: String(m.mime || ''), moved: 0, have: new Uint8Array(Math.ceil(Math.ceil(m.size / BLOCK) / 8)), state: 'waiting', over: false, writes: Promise.resolve() };
    transfers.set(t.id, t); addRow(t);
    t.ready = makeSink(t).then(s => { t.sink = s; }, () => {
      t.why = 'space'; finish(t, 'failed', 'আপনার ডিভাইসে যথেষ্ট জায়গা নেই।');
    });
  }
  await t.ready;
  await t.writes;                          // blocks still on their way to disk count as received
  if (c !== conn) return;
  if (t.state === 'done') return send(c, { t: 'done', id: t.id });
  if (t.over) return send(c, { t: 'cancel', id: t.id, why: t.why });
  t.state = 'moving'; paint(t);
  send(c, { t: 'accept', id: t.id, have: b64(t.have) });
  if (t.size === 0) storeBlock(t, 0, new Blob());
}
function onChunk(lane, data) {
  const v = new DataView(data), t = transfers.get(v.getUint32(0)), at = v.getFloat64(4);
  if (!t || t.dir !== 'in' || t.over || !(at >= 0 && at < t.size)) return;
  const b = Math.floor(at / BLOCK), key = t.id + ':' + b, part = new Uint8Array(data, HEADER);
  let q = lane.partial.get(key);
  if (at === b * BLOCK) lane.partial.set(key, q = { parts: [], n: 0 });
  if (!q || at !== b * BLOCK + q.n || q.n + part.length > blockLen(t, b)) return;
  q.parts.push(part); q.n += part.length;
  if (q.n === blockLen(t, b)) { lane.partial.delete(key); storeBlock(t, b, new Blob(q.parts)); }
}
function storeBlock(t, b, blob) {
  t.writes = t.writes.then(async () => {
    if (t.over) return;
    if (blob.size && !(t.have[b >> 3] >> (b & 7) & 1)) {
      await t.sink.write(b * BLOCK, blob);
      if (t.over) return;
      t.have[b >> 3] |= 1 << (b & 7);
      t.moved += blob.size; paint(t);
    }
    if (blob.size) send(conn, { t: 'ack', id: t.id, b });
    if (t.moved === t.size) {
      const file = await t.sink.close();
      if (t.over) return;
      t.url = URL.createObjectURL(file.slice(0, file.size, t.mime || 'application/octet-stream'));
      send(conn, { t: 'done', id: t.id });
      finish(t, 'done'); save(t);
    }
  }).catch(err => {
    console.error(err);
    if (t.over) return;
    t.why = 'space'; send(conn, { t: 'cancel', id: t.id, why: 'space' });
    finish(t, 'failed', 'ফাইল লেখা যায়নি। ডিভাইসে জায়গা আছে কি না দেখুন।');
  });
}
function finish(t, state, note = '') {
  t.over = true; t.state = state; t.note = note; t.todo = []; t.flying?.clear();
  if (t.dir === 'in' && state !== 'done') Promise.resolve(t.ready).then(() => t.sink?.abort()).catch(() => {});
  if (conn) { for (const l of conn.lanes) l.wake?.(); kick(conn); }
  paint(t);
}
function cancel(t) {
  if (t.over) return;
  send(conn, { t: 'cancel', id: t.id });
  finish(t, 'failed', 'আপনি বাতিল করেছেন।');
}
function save(t) {
  const a = document.createElement('a');
  a.href = t.url; a.download = t.name;
  document.body.append(a); a.click(); a.remove();
}

/* Incoming data goes to the browser's private disk area, so files far bigger than
   the phone's memory work. If that area is missing, memory is used. */
const lockName = d => 'file-setu-' + d;
let dirPromise;
function sessionDir() {
  return dirPromise ||= (async () => {
    const root = await navigator.storage.getDirectory();
    const mine = 'in-' + pageId;
    await new Promise((ok, no) => navigator.locks.request(lockName(mine), () => { ok(); return new Promise(() => {}); }).catch(no));
    return root.getDirectoryHandle(mine, { create: true });
  })();
}
async function sweepOld() {                // leftovers of pages that are closed
  try {
    const root = await navigator.storage.getDirectory();
    const held = new Set((await navigator.locks.query()).held.map(l => l.name));
    for await (const name of root.keys())
      if (name.startsWith('in-') && !held.has(lockName(name))) await root.removeEntry(name, { recursive: true }).catch(() => {});
  } catch {}
}
async function makeSink(t) {
  let writer, handle, dir;
  try {
    dir = await sessionDir();
    handle = await dir.getFileHandle(String(t.id), { create: true });
    writer = await handle.createWritable();
  } catch {
    const parts = [];
    return { write: async (at, b) => { parts[at / BLOCK] = b; }, close: async () => new Blob(parts), abort: async () => { parts.length = 0; } };
  }
  const { quota, usage } = await navigator.storage.estimate();
  if (quota && t.size > quota - usage) { await writer.abort(); throw new Error('no space'); }
  return {
    write: (position, data) => writer.write({ type: 'write', position, data }),
    close: async () => { await writer.close(); return handle.getFile(); },
    abort: async () => { await writer.abort().catch(() => {}); await dir.removeEntry(String(t.id)).catch(() => {}); },
  };
}

/* ---------- interface ---------- */
const bn = (n, d = 0) => n.toLocaleString('bn-BD', { maximumFractionDigits: d });
function size(n) {
  const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0;
  while (n >= 1024 && i < 4) { n /= 1024; i++; }
  return bn(n, i > 1 ? 1 : 0) + ' ' + u[i];
}
function duration(s) {
  if (s < 60) return bn(Math.ceil(s)) + ' সেকেন্ড';
  if (s < 3600) return bn(Math.ceil(s / 60)) + ' মিনিট';
  return bn(s / 3600, 1) + ' ঘণ্টা';
}
function deviceName() {
  const u = navigator.userAgent;
  return /Android/.test(u) ? 'Android' : /iPhone|iPad/.test(u) ? 'iPhone' : /Windows/.test(u) ? 'Windows PC' : /Mac/.test(u) ? 'Mac' : 'PC';
}
function addRow(t) {
  const li = document.createElement('li');
  const name = Object.assign(document.createElement('div'), { className: 'name', textContent: (t.dir === 'out' ? '↑ ' : '↓ ') + t.name });
  const btn = document.createElement('button');
  const info = Object.assign(document.createElement('div'), { className: 'info' });
  const bar = Object.assign(document.createElement('progress'), { max: t.size || 1, value: 0 });
  bar.setAttribute('aria-label', t.name);
  btn.onclick = () => t.state === 'done' ? save(t) : cancel(t);
  li.append(name, btn, info, bar);
  t.ui = { li, btn, info, bar };
  $('list').prepend(li);
  draw(t);
}
function paint(t) {                        // at most five redraws a second while moving
  if (t.timer) return;
  t.timer = setTimeout(() => { t.timer = 0; draw(t); }, t.over ? 0 : 200);
  if (t.over) { clearTimeout(t.timer); t.timer = 0; draw(t); }
}
function draw(t) {
  const { li, btn, info, bar } = t.ui, now = performance.now();
  bar.value = t.size ? t.moved : t.state === 'done' ? 1 : 0;
  bar.hidden = t.over;
  li.className = t.state === 'failed' ? 'bad' : '';
  btn.hidden = t.over && !(t.state === 'done' && t.dir === 'in');
  btn.textContent = t.state === 'done' ? 'সেভ করুন' : 'বাতিল';
  if (t.state !== 'moving') t.marks = null;
  let text;
  if (t.state === 'done') text = size(t.size) + ' · ' + (t.dir === 'out' ? 'পৌঁছে গেছে' : 'পেয়ে গেছেন');
  else if (t.state === 'failed') text = t.note;
  else if (t.state === 'moving') {
    (t.marks ||= []).push([now, t.moved]);
    while (t.marks.length > 2 && now - t.marks[0][0] > 5000) t.marks.shift();
    const [t0, m0] = t.marks[0], rate = now - t0 > 400 ? (t.moved - m0) / (now - t0) * 1000 : 0;
    text = `${size(t.moved)} / ${size(t.size)}`;
    if (rate > 0) text += ` · ${size(rate)}/s · আর ${duration((t.size - t.moved) / rate)}`;
  }
  else if (t.state === 'paused') text = `${size(t.moved)} / ${size(t.size)} · সংযোগ ফিরলে এখান থেকেই চলবে`;
  else if (t.state === 'ready') text = size(t.size) + ' · লাইনে আছে';
  else text = size(t.size) + ' · ' + (isUp() ? 'শুরু হচ্ছে' : 'বন্ধু যুক্ত হলেই যাবে');
  info.textContent = text;
}
function setHint(text) { $('hint').textContent = text; $('hint').hidden = !text; }
function refresh() {
  const up = isUp();
  $('link').dataset.link = up ? 'on' : conn || (sigOpen() && role === 'guest') ? 'trying' : 'off';
  $('peer').textContent = up && peerName ? `বন্ধু (${peerName})` : 'বন্ধু';
  $('status').textContent = up ? 'যুক্ত আছেন। এখন দুজনেই ফাইল পাঠাতে পারবেন।' + ({ local: ' একই WiFi-তে আছেন, তাই ফাইল পাঠাতে MB কাটবে না।', internet: ' ফাইল ইন্টারনেট দিয়ে যাবে, তাই ফাইলের সমান MB কাটবে।' }[conn.path] || '')
    : stoodDown ? 'এখানে বন্ধ আছে।'
    : !sigOpen() ? 'ইন্টারনেটে যুক্ত হচ্ছে…'
    : role === 'host' ? (conn ? 'বন্ধুকে পাওয়া গেছে, যুক্ত হচ্ছে…' : 'বন্ধুর জন্য অপেক্ষা করছি।')
    : hostAway ? 'বন্ধু এখনো অ্যাপ খোলেনি। খুললেই যুক্ত হয়ে যাবে।' : 'বন্ধুর সাথে যুক্ত হচ্ছে…';
  if (!up && iceFails >= 2) setHint('এই দুই নেটওয়ার্কের মধ্যে সরাসরি সংযোগ হচ্ছে না। একজন মোবাইল ডেটা থেকে WiFi-তে, বা WiFi থেকে মোবাইল ডেটায় গিয়ে দেখুন।');
  $('invite').hidden = role !== 'host' || up;
  $('guest').hidden = role !== 'guest';
}
let wakeLock;
async function keepAwake() {
  if (!isUp() || document.visibilityState !== 'visible' || (wakeLock && !wakeLock.released)) return;
  try { wakeLock = await navigator.wakeLock.request('screen'); } catch {}
}
document.addEventListener('visibilitychange', keepAwake);

const inviteLink = () => location.href.split('#')[0] + '#' + code;
const flash = (b, text) => { const old = b.dataset.t ||= b.textContent; b.textContent = text; setTimeout(() => { b.textContent = old; }, 1800); };
async function copy(btn) {
  try { await navigator.clipboard.writeText(isLocal ? showCode(code) : inviteLink()); flash(btn, 'কপি হয়েছে'); }
  catch { getSelection().selectAllChildren($('code')); flash(btn, 'কোডটা হাতে কপি করুন'); }
}
function join(c) { location.hash = c; }     // hashchange reloads the page in the new role
addEventListener('hashchange', () => location.reload());

$('copy').onclick = e => copy(e.currentTarget);
$('share').onclick = async e => {
  const text = 'ফাইল নিতে বা পাঠাতে এই লিংক খুলুন: ';
  if (!navigator.share) return copy(e.currentTarget);
  try { await navigator.share({ title: 'ফাইল সেতু', text, url: inviteLink() }); } catch {}
};
$('renew').onclick = () => {
  if (!confirm('নতুন কোড নিলে পুরোনো লিংক আর কাজ করবে না। নতুন কোড নেবেন?')) return;
  localStorage.setItem('fs-code', newCode()); location.reload();
};
$('join').onsubmit = e => {
  e.preventDefault();
  const c = parseCode($('joincode').value);
  if (!c) $('joinerr').textContent = 'কোডটা ঠিক নেই। ৮টি অক্ষর বা সংখ্যা হবে, যেমন ABCD-2345।';
  else if (c === code) $('joinerr').textContent = 'এটা আপনার নিজের কোড। বন্ধুর কোডটা লিখুন।';
  else join(c);
};
$('leave').onclick = () => { history.replaceState(null, '', location.pathname + location.search); location.reload(); };
$('pick').onclick = () => $('files').click();
$('files').onchange = e => { addFiles([...e.target.files]); e.target.value = ''; };
addEventListener('dragover', e => { e.preventDefault(); document.body.classList.add('over'); });
addEventListener('dragleave', e => { if (!e.relatedTarget) document.body.classList.remove('over'); });
addEventListener('drop', e => {
  e.preventDefault(); document.body.classList.remove('over');
  const items = [...e.dataTransfer.items].filter(i => i.kind === 'file');
  const folders = items.some(i => i.webkitGetAsEntry?.()?.isDirectory);
  addFiles(items.filter(i => !i.webkitGetAsEntry?.()?.isDirectory).map(i => i.getAsFile()).filter(Boolean));
  if (folders) setHint('ফোল্ডার সরাসরি পাঠানো যায় না। আগে ZIP করে নিন।');
});
addEventListener('beforeunload', e => { if ([...transfers.values()].some(t => !t.over)) e.preventDefault(); });

let installEvent;
addEventListener('beforeinstallprompt', e => { e.preventDefault(); installEvent = e; $('install').hidden = false; });
$('install').onclick = () => { installEvent?.prompt(); $('install').hidden = true; };

(async function start() {
  $('code').textContent = showCode(code);
  $('guestcode').textContent = showCode(code);
  if (isLocal) $('copy').textContent = 'কোড কপি করুন', $('share').hidden = true;
  if (/FBAN|FBAV|FB_IAB|Instagram/.test(navigator.userAgent)) {
    $('inapp').hidden = false;
    if (/Android/.test(navigator.userAgent))
      $('openchrome').href = `intent://${location.host}${location.pathname}#Intent;scheme=https;package=com.android.chrome;S.browser_fallback_url=${encodeURIComponent(location.href)};end`;
    else $('openchrome').hidden = true;
  }
  if (!window.isSecureContext || !crypto.subtle || !window.RTCPeerConnection) {
    $('status').textContent = 'এই ব্রাউজারে অ্যাপটা চলবে না। Chrome-এ https লিংক দিয়ে খুলুন।';
    return;
  }
  if ('serviceWorker' in navigator && location.protocol !== 'file:') navigator.serviceWorker.register('sw.js').catch(() => {});
  sweepOld();
  await deriveKeys();
  refresh();
  brokers = BROKERS.map(u => new Broker(u));
})();
