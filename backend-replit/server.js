'use strict';
/* LOCKUP backend v6.2 — entity store in local JSON file (Replit). Vercel Blob store was suspended (usage quota) 2026-12-20.
   v5 kept the whole DB in ONE blob and read-modify-wrote it on every
   poll/send/call-signal; Blob overwrites are not read-your-write, so a
   stale copy overwrote newer messages (sent msg vanished, call signals
   lost -> stuck Connecting). v6 never overwrites shared state:
   user/<name>, conv/<id>, msg/<conv>/<id>, evt/<to>/<id>, friend/, req/,
   call/<id>, presence/<id> are separate blobs; messages/events are
   create-only. Legacy v5 DB is read-merged so existing IDs/chats live. */
const crypto = require('crypto');
const VERSION = '6.2.0';
const TOKEN_TTL = 30 * 24 * 3600 * 1000;
const nowIso = () => new Date().toISOString();
const sha = s => crypto.createHash('sha256').update(s).digest('hex');
const fs = require('fs');
const pathMod = require('path');
const DATA_FILE = process.env.DATA_FILE || pathMod.join(__dirname, 'data-v6.json');
let storeMap = null, saveTimer = null;
function localStore() {
  if (storeMap) return storeMap;
  storeMap = new Map();
  try {
    const d = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
    for (const [k, v] of Object.entries(d)) storeMap.set(k, v);
  } catch (e) { }
  return storeMap;
}
function scheduleSave() {
  if (saveTimer) return;
  saveTimer = setTimeout(() => {
    saveTimer = null;
    try {
      const tmp = DATA_FILE + '.tmp.' + process.pid;
      fs.writeFileSync(tmp, JSON.stringify(Object.fromEntries(localStore())));
      fs.renameSync(tmp, DATA_FILE);
    } catch (e) { console.error('save failed', e); }
  }, 150);
}
async function putJson(path, obj, overwrite) {
  if (!overwrite && localStore().has(path)) return false;
  localStore().set(path, JSON.stringify(obj)); scheduleSave(); return true;
}
async function getJson(path) {
  const t = localStore().get(path);
  return t ? JSON.parse(t) : null;
}
async function listJson(prefix) {
  return [...localStore().entries()].filter(([k]) => k.startsWith(prefix))
    .map(([, v]) => { try { return JSON.parse(v); } catch { return null; } })
    .filter(Boolean);
}
async function delBlob(path) { if (localStore().delete(path)) scheduleSave(); }

/* ---------- legacy v5 DB (read-merge only) ---------- */
let legacyCache = null, legacyAt = 0;
async function legacy() {
  if (legacyCache && Date.now() - legacyAt < 1800000) return legacyCache;
  const d = await getJson('lockup-db-v5.json');
  legacyCache = (d && Array.isArray(d.users)) ? d :
    { secret: null, users: [], friendRequests: [], friendships: [],
      conversations: [], messages: [], calls: [], events: [] };
  legacyAt = Date.now();
  return legacyCache;
}
let secretCache = null;
async function secret() {
  if (secretCache) return secretCache;
  const l = await legacy();
  if (l.secret) return (secretCache = l.secret);
  const m = await getJson('meta/secret.json');
  if (m && m.secret) return (secretCache = m.secret);
  const s = crypto.randomBytes(32).toString('hex');
  if (await putJson('meta/secret.json', { secret: s }, false)) return s;
  const m2 = await getJson('meta/secret.json');
  return (m2 && m2.secret) || s;
}

/* ---------- presence (per-user blob) ---------- */
const presenceCache = new Map(); let presenceCacheAt = 0;
const presenceTouchedAt = new Map();
async function touchPresence(userId) {
  const now = Date.now();
  presenceCache.set(userId, now);
  if (now - (presenceTouchedAt.get(userId) || 0) < 30000) return;
  presenceTouchedAt.set(userId, now);
  try { await putJson('presence/' + userId + '.json', { userId, at: now }, true); }
  catch (e) { }
}
async function loadPresence() {
  if (Date.now() - presenceCacheAt < 15000) return;
  presenceCacheAt = Date.now();
  const vals = await listJson('presence/');
  for (const v of vals) if (v && v.userId && v.at)
    presenceCache.set(v.userId, Math.max(presenceCache.get(v.userId) || 0, v.at));
}
const isOnline = u => !!u &&
  (Date.now() - Math.max(u.lastActive || 0, presenceCache.get(u.id) || 0) < 60000);

/* ---------- users ---------- */
const userCache = new Map();
async function getUser(username) {
  const uname = String(username || '').toLowerCase().replace(/^@/, '').trim();
  if (!uname) return null;
  const hit = userCache.get(uname);
  if (hit && Date.now() - hit.at < 120000) return hit.user;
  const u = await getJson('user/' + uname + '.json');
  let user = u ? (u.deleted ? null : u) : null;
  if (!u) {
    const l = await legacy();
    user = l.users.find(x => x.username === uname) || null;
  }
  if (user) userCache.set(uname, { user, at: Date.now() });
  return user;
}
let allUsersCache = null, allUsersAt = 0;
async function allUsers() {
  if (allUsersCache && Date.now() - allUsersAt < 120000) return allUsersCache;
  const map = new Map();
  for (const u of (await legacy()).users) map.set(u.username, u);
  for (const u of await listJson('user/')) {
    if (u.deleted) map.delete(u.username); else map.set(u.username, u);
  }
  allUsersCache = [...map.values()]; allUsersAt = Date.now();
  return allUsersCache;
}
function publicUser(u) {
  if (!u) return null;
  return { id: u.id, username: u.username, displayName: u.displayName,
    about: u.about || '', avatar: u.avatar || null,
    online: isOnline(u), lastSeen: u.lastSeen || null };
}
function hashPassword(p) {
  const salt = crypto.randomBytes(16).toString('hex');
  return salt + ':' + crypto.scryptSync(p, salt, 64).toString('hex');
}
function verifyPassword(p, stored) {
  try {
    const [salt, hash] = String(stored).split(':');
    const c = crypto.scryptSync(p, salt, 64), e = Buffer.from(hash, 'hex');
    return c.length === e.length && crypto.timingSafeEqual(c, e);
  } catch { return false; }
}
const b64 = b => Buffer.from(b).toString('base64url');
async function signToken(user) {
  const payload = b64(JSON.stringify({ sub: user.id, username: user.username,
    iat: Date.now(), exp: Date.now() + TOKEN_TTL }));
  return payload + '.' +
    crypto.createHmac('sha256', await secret()).update(payload).digest('base64url');
}
async function verifyToken(token) {
  try {
    const [payload, sig] = String(token || '').split('.');
    if (!payload || !sig) return null;
    const exp = crypto.createHmac('sha256', await secret())
      .update(payload).digest('base64url');
    const a = Buffer.from(sig), b = Buffer.from(exp);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return null;
    const claims = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (claims.exp && Date.now() > claims.exp) return null;
    const user = await getUser(claims.username);
    return (user && user.id === claims.sub) ? user : null;
  } catch { return null; }
}

/* ---------- events (append-only) ---------- */
async function pushEvent(toId, event, payload) {
  const at = Date.now();
  const id = at + '-' + crypto.randomUUID();
  try {
    await putJson('evt/' + toId + '/' + id + '.json',
      { eventId: id, seq: at, at, toId, event, payload }, false);
  } catch (e) { }
}

async function listEvents(userId, since) {
  const prefix = 'evt/' + userId + '/';
  const cutoff = Date.now() - 15 * 60 * 1000;
  const from = since > 0 ? Math.max(cutoff, since - 30000) : cutoff;
  const all = await listJson(prefix);
  for (const e of all) if (e.at <= cutoff && e.eventId)
    delBlob(prefix + e.eventId + '.json');
  return all.filter(e => e.at > from);
}


/* ---------- TURN / ICE servers ----------
   The old openrelay.metered.ca static credentials are dead (host
   parked, legacy user/pass rejected) -> no relay candidates on
   carrier CGNAT -> calls stuck on Connecting. Serve ICE config
   from the backend so TURN can be fixed by env vars alone, with
   no new APK: set METERED_API_KEY (+ METERED_APP_NAME) for a free
   Metered account, or TURN_URLS/TURN_USERNAME/TURN_CREDENTIAL for
   a self-hosted coturn. Fallback: staticauth OpenRelay coturn
   REST credentials (time-limited HMAC, secret is public). */
let turnCache = null, turnCacheAt = 0;
async function iceServers() {
  if (turnCache && Date.now() - turnCacheAt < 3600000) return turnCache;
  const servers = [
    { urls: 'stun:stun.l.google.com:19302' },
    { urls: 'stun:stun1.l.google.com:19302' },
    { urls: 'stun:stun.cloudflare.com:3478' }
  ];
  if (process.env.TURN_URLS) {
    for (const u of process.env.TURN_URLS.split(',').map(x => x.trim()).filter(Boolean))
      servers.push({ urls: u, username: process.env.TURN_USERNAME || '',
        credential: process.env.TURN_CREDENTIAL || '' });
  }
  if (process.env.METERED_API_KEY) {
    try {
      const app = process.env.METERED_APP_NAME || 'lockup';
      const r = await fetch('https://' + app +
        '.metered.live/api/v1/turn/credentials?apiKey=' +
        encodeURIComponent(process.env.METERED_API_KEY));
      if (r.ok) {
        const arr = await r.json();
        if (Array.isArray(arr)) for (const x of arr) if (x && x.urls) servers.push(x);
      }
    } catch (e) { }
  }
  const host = process.env.TURN_STATIC_HOST || 'staticauth.openrelay.metered.ca';
  const secret = process.env.TURN_STATIC_SECRET || 'openrelayprojectsecret';
  const username = String(Math.floor(Date.now() / 1000) + 86400) + ':lockup';
  const credential = crypto.createHmac('sha1', secret)
    .update(username).digest('base64');
  for (const u of ['turn:' + host + ':80', 'turn:' + host + ':443',
      'turn:' + host + ':443?transport=tcp', 'turns:' + host + ':443',
      'turn:' + host + ':3478'])
    servers.push({ urls: u, username, credential });
  turnCache = servers; turnCacheAt = Date.now();
  return servers;
}

/* ---------- conversations & messages ---------- */
async function allConvs() {
  const map = new Map();
  for (const c of (await legacy()).conversations) map.set(c.id, { ...c });
  for (const c of await listJson('conv/')) map.set(c.id, { ...c });
  const leaves = await listJson('convleave/');
  for (const lv of leaves) {
    const c = map.get(lv.conversationId);
    if (c) c.memberIds = c.memberIds.filter(id => id !== lv.userId);
  }
  return [...map.values()];
}
async function getConv(id) {
  const c = await getJson('conv/' + id + '.json');
  const base = c || (await legacy()).conversations.find(x => x.id === id);
  if (!base) return null;
  const conv = { ...base, memberIds: [...base.memberIds] };
  const leaves = await listJson('convleave/' + id + '/');
  for (const lv of leaves)
    conv.memberIds = conv.memberIds.filter(x => x !== lv.userId);
  return conv;
}
async function loadMessages(convId) {
  const map = new Map();
  for (const m of (await legacy()).messages)
    if (m.conversationId === convId) map.set(m.id, { ...m });
  for (const m of await listJson('msg/' + convId + '/')) map.set(m.id, { ...m });
  const msgs = [...map.values()];
  const [reads, reacts, dels, hiddens] = await Promise.all([
    listJson('read/' + convId + '/'), listJson('react/' + convId + '/'),
    listJson('del/' + convId + '/'), listJson('hidden/' + convId + '/')]);
  for (const m of msgs) {
    m.readBy = [...(m.readBy || [])];
    m.deliveredTo = [...(m.deliveredTo || [])];
    m.reactions = [...(m.reactions || [])];
    m.hiddenFor = [...(m.hiddenFor || [])];
    const createdMs = Date.parse(m.createdAt) || 0;
    for (const r of reads) if (r.at >= createdMs && r.userId !== m.senderId) {
      if (!m.readBy.includes(r.userId)) m.readBy.push(r.userId);
      if (!m.deliveredTo.includes(r.userId)) m.deliveredTo.push(r.userId);
    }
    for (const r of reacts) if (r.messageId === m.id) {
      m.reactions = m.reactions.filter(x => x.username !== r.username);
      if (r.emoji) m.reactions.push({ username: r.username, emoji: r.emoji });
    }
    if (dels.some(x => x.messageId === m.id)) {
      m.deleted = true; m.text = null; m.dataUrl = null; m.reactions = [];
    }
    for (const h of hiddens) if (h.messageId === m.id &&
      !m.hiddenFor.includes(h.userId)) m.hiddenFor.push(h.userId);
  }
  return msgs.sort((a, b) =>
    String(a.createdAt).localeCompare(String(b.createdAt)) ||
    String(a.id).localeCompare(String(b.id)));
}
function publicMessage(m) {
  const del = !!m.deleted;
  return { id: m.id, conversationId: m.conversationId, senderId: m.senderId,
    senderUsername: m.senderUsername, type: m.type,
    text: del ? null : (m.text != null ? m.text : null),
    dataUrl: del ? null : (m.dataUrl != null ? m.dataUrl : null),
    createdAt: m.createdAt, deliveredTo: m.deliveredTo || [],
    readBy: m.readBy || [], reactions: del ? [] : (m.reactions || []),
    deleted: del };
}
const hiddenFor = (m, uid) => Array.isArray(m.hiddenFor) && m.hiddenFor.includes(uid);
async function convView(conv, viewerId, usersById) {
  const members = conv.memberIds.map(id => usersById.get(id)).filter(Boolean)
    .map(publicUser);
  let title = conv.title || '';
  if (conv.type === 'dm') {
    const other = conv.memberIds.map(id => usersById.get(id))
      .find(u => u && u.id !== viewerId);
    title = other ? (other.displayName || other.username) : title;
  }
  const msgs = (await loadMessages(conv.id)).filter(m => !hiddenFor(m, viewerId));
  const last = msgs.length ? msgs[msgs.length - 1] : null;
  const unread = msgs.filter(m => !m.deleted && m.senderId !== viewerId &&
    !(m.readBy || []).includes(viewerId)).length;
  return { id: conv.id, type: conv.type, title, members,
    lastMessage: last ? publicMessage(last) : null, unread,
    updatedAt: last ? last.createdAt : conv.updatedAt };
}

async function readBody(req) {
  if (req.body && typeof req.body === 'object') return req.body;
  const chunks = [];
  for await (const c of req) chunks.push(c);
  const text = Buffer.concat(chunks).toString('utf8');
  if (!text) return {};
  try { return JSON.parse(text); } catch { return {}; }
}
const USERNAME_RE = /^[a-z0-9_]{3,20}$/;
const MAX_DATA_URL = 3.4 * 1024 * 1024;

const handler = async (req, res) => {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PATCH,PUT,DELETE,OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
  if (req.method === 'OPTIONS') return res.status(204).end();
  const url = new URL(req.url, 'http://x');
  const path = url.pathname.replace(/\/+$/, '') || '/';
  const send = (code, obj) => res.status(code).json(obj);
  try {
    const body = ['POST', 'PATCH', 'PUT', 'DELETE'].includes(req.method)
      ? await readBody(req) : {};
    if (path === '/health' || path === '/') {
      const users = await allUsers();
      return send(200, { ok: true, app: 'LOCKUP', version: VERSION,
        users: users.length });
    }
    if (path === '/api/register' && req.method === 'POST') {
      const uname = String(body.username || '').toLowerCase().replace(/^@/, '').trim();
      if (!USERNAME_RE.test(uname)) return send(400, { error: 'Username must be 3-20 chars: lowercase letters, numbers, underscore' });
      if (typeof body.password !== 'string' || body.password.length < 6)
        return send(400, { error: 'Password must be at least 6 characters' });
      if (await getUser(uname)) return send(409, { error: 'Username already taken' });
      const user = { id: crypto.randomUUID(), username: uname,
        displayName: (body.displayName && String(body.displayName).trim())
          ? String(body.displayName).trim().slice(0, 50) : uname,
        about: '', avatar: null, passwordHash: hashPassword(body.password),
        createdAt: nowIso(), lastSeen: null, lastActive: Date.now() };
      const existing = await getJson('user/' + uname + '.json');
      const wrote = await putJson('user/' + uname + '.json', user,
        !!(existing && existing.deleted));
      if (!wrote) return send(409, { error: 'Username already taken' });
      allUsersAt = 0; await touchPresence(user.id);
      return send(201, { token: await signToken(user), user: publicUser(user) });
    }
    if (path === '/api/login' && req.method === 'POST') {
      const user = await getUser(body.username);
      if (!user || typeof body.password !== 'string' ||
          !verifyPassword(body.password, user.passwordHash))
        return send(401, { error: 'Invalid username or password' });
      await loadPresence(); await touchPresence(user.id);
      return send(200, { token: await signToken(user), user: publicUser(user) });
    }
    const token = (req.headers.authorization || '').replace(/^Bearer\s+/i, '');
    const me = token && await verifyToken(token);
    if (!me) return send(401, { error: 'Unauthorized' });
    await loadPresence();
    await touchPresence(me.id);

    if (path === '/api/me' && req.method === 'GET')
      return send(200, { user: publicUser(me) });
    if (path === '/api/me' && req.method === 'PATCH') {
      const user = { ...me };
      if (body.avatar !== undefined) {
        if (body.avatar === null || body.avatar === '') user.avatar = null;
        else if (typeof body.avatar !== 'string' || !body.avatar.startsWith('data:image/'))
          return send(400, { error: 'avatar must be a data:image/ data URL' });
        else if (body.avatar.length > 1500000)
          return send(400, { error: 'avatar too large' });
        else user.avatar = body.avatar;
      }
      if (body.displayName !== undefined) {
        if (typeof body.displayName !== 'string' || !body.displayName.trim())
          return send(400, { error: 'displayName must be a non-empty string' });
        user.displayName = body.displayName.trim().slice(0, 50);
      }
      if (body.about !== undefined) user.about = String(body.about).slice(0, 200);
      await putJson('user/' + me.username + '.json', user, true);
      return send(200, { user: publicUser(user) });
    }
    if (path === '/api/me' && req.method === 'DELETE') {
      await putJson('user/' + me.username + '.json',
        { ...me, deleted: true }, true);
      allUsersAt = 0; userCache.delete(me.username);
      return send(200, { ok: true });
    }
    if (path === '/api/me/password' && req.method === 'POST') {
      if (!verifyPassword(String(body.currentPassword || ''), me.passwordHash))
        return send(401, { error: 'Current password is wrong' });
      if (typeof body.newPassword !== 'string' || body.newPassword.length < 6)
        return send(400, { error: 'Password must be at least 6 characters' });
      await putJson('user/' + me.username + '.json',
        { ...me, passwordHash: hashPassword(body.newPassword) }, true);
      return send(200, { ok: true });
    }
    if (path === '/api/users/search' && req.method === 'GET') {
      const q = String(url.searchParams.get('q') || '').toLowerCase()
        .replace(/^@/, '').trim();
      let users = (await allUsers()).filter(u => u.id !== me.id)
        .filter(u => !q || u.username.includes(q) ||
          (u.displayName || '').toLowerCase().includes(q));
      if (q && !users.some(u => u.username === q)) {
        const exact = await getUser(q);
        if (exact && exact.id !== me.id) users.unshift(exact);
      }
      return send(200, { users: users.slice(0, 20).map(publicUser) });
    }
    if (path === '/api/turn' && req.method === 'GET') {
      return send(200, { iceServers: await iceServers() });
    }
    if (path === '/api/events' && req.method === 'GET') {
      const since = parseInt(url.searchParams.get('since') || '0', 10) || 0;
      const cutoff = Date.now() - 15 * 60 * 1000;
      const mine = await listEvents(me.id, since);
      const legacyEvents = ((await legacy()).events || [])
        .filter(e => e.toId === me.id && e.at > cutoff)
        .map(e => ({ eventId: 'legacy-' + e.seq, seq: e.at, at: e.at,
          event: e.event, payload: e.payload }));
      const events = [...mine, ...legacyEvents]
        .filter(e => e.at > cutoff && e.at > (since > 0 ? since - 30000 : 0))
        .sort((a, b) => a.at - b.at)
        .map(e => ({ eventId: e.eventId, seq: e.at, event: e.event,
          payload: e.payload }));
      const users = await allUsers();
      const presence = users.filter(u => u.id !== me.id).map(u =>
        ({ userId: u.id, username: u.username, online: isOnline(u),
           lastSeen: u.lastSeen || null }));
      return send(200, { events,
        seq: Math.max(since, events.length ? events[events.length - 1].seq : since),
        presence });
    }
    if (path === '/api/typing' && req.method === 'POST') {
      const conv = await getConv(body.conversationId);
      if (conv && conv.memberIds.includes(me.id))
        for (const id of conv.memberIds) if (id !== me.id)
          await pushEvent(id, 'typing', { conversationId: conv.id,
            username: me.username, typing: !!body.typing });
      return send(200, { ok: true });
    }
    if (path === '/api/call/event' && req.method === 'POST') {
      const { kind, callId, toUsername, video, data } = body;
      const peer = await getUser(toUsername);
      if (!callId || !peer) return send(404, { error: 'User not found' });
      if (kind === 'invite') {
        await putJson('call/' + callId + '.json',
          { id: callId, callerId: me.id, calleeId: peer.id, video: !!video,
            status: 'ringing', startedAt: nowIso(), endedAt: null }, false);
        await pushEvent(peer.id, 'call:invite', { callId,
          fromUsername: me.username, fromDisplayName: me.displayName,
          video: !!video });
        await pushEvent(me.id, 'call:status', { callId,
          status: isOnline(peer) ? 'ringing' : 'connecting' });
      } else if (['accept', 'reject', 'end'].includes(kind)) {
        const call = await getJson('call/' + callId + '.json');
        if (call) {
          if (kind === 'accept') call.status = 'ongoing';
          if (kind === 'reject') { call.status = 'rejected'; call.endedAt = nowIso(); }
          if (kind === 'end') {
            call.status = call.status === 'ringing' ? 'cancelled' : 'ended';
            call.endedAt = nowIso();
          }
          await putJson('call/' + callId + '.json', call, true);
        }
        await pushEvent(peer.id, 'call:' + kind,
          { callId, fromUsername: me.username });
      } else if (kind === 'signal') {
        await pushEvent(peer.id, 'call:signal',
          { callId, fromUsername: me.username, data });
      } else return send(400, { error: 'Unknown kind' });
      return send(200, { ok: true });
    }
    /* friends */
    async function friendState() {
      const l = await legacy();
      const friendships = [...(l.friendships || [])];
      for (const f of await listJson('friend/'))
        if (!friendships.some(x => x.userIds.includes(f.userIds[0]) &&
            x.userIds.includes(f.userIds[1]))) friendships.push(f);
      const requests = [...(l.friendRequests || [])];
      for (const r of await listJson('req/'))
        if (!requests.some(x => x.fromId === r.fromId && x.toId === r.toId))
          requests.push(r);
      return { friendships, requests };
    }
    const areFriends = (fs, a, b) =>
      fs.some(f => f.userIds.includes(a) && f.userIds.includes(b));
    if (path === '/api/friends/request' && req.method === 'POST') {
      const target = await getUser(body.username);
      if (!target) return send(404, { error: 'User not found' });
      if (target.id === me.id)
        return send(400, { error: 'Cannot send friend request to yourself' });
      const { friendships, requests } = await friendState();
      if (areFriends(friendships, me.id, target.id))
        return send(409, { error: 'Already friends' });
      const rev = requests.find(r => r.fromId === target.id && r.toId === me.id);
      if (rev) {
        await delBlob('req/' + target.id + '_' + me.id + '.json');
        const pair = [me.id, target.id].sort();
        await putJson('friend/' + pair.join('_') + '.json',
          { id: 'f-' + sha(pair.join('_')).slice(0, 24), userIds: pair,
            createdAt: nowIso() }, false);
        await pushEvent(target.id, 'friend:accepted', { user: publicUser(me) });
        await pushEvent(me.id, 'friend:accepted', { user: publicUser(target) });
      } else if (!requests.some(r => r.fromId === me.id && r.toId === target.id)) {
        await putJson('req/' + me.id + '_' + target.id + '.json',
          { id: 'r-' + sha(me.id + '_' + target.id).slice(0, 24),
            fromId: me.id, toId: target.id, createdAt: nowIso() }, false);
        await pushEvent(target.id, 'friend:request', { from: publicUser(me) });
      }
      return send(200, { ok: true });
    }
    if (path === '/api/friends' && req.method === 'GET') {
      const { friendships, requests } = await friendState();
      const usersById = new Map((await allUsers()).map(u => [u.id, u]));
      const friends = friendships.filter(f => f.userIds.includes(me.id))
        .map(f => usersById.get(f.userIds.find(id => id !== me.id)))
        .filter(Boolean).map(publicUser);
      const incoming = requests.filter(r => r.toId === me.id)
        .map(r => ({ id: r.id, from: publicUser(usersById.get(r.fromId)) }))
        .filter(r => r.from);
      const outgoing = requests.filter(r => r.fromId === me.id)
        .map(r => ({ id: r.id, to: publicUser(usersById.get(r.toId)) }))
        .filter(r => r.to);
      return send(200, { friends, incoming, outgoing });
    }
    if (path === '/api/friends/respond' && req.method === 'POST') {
      const { requests } = await friendState();
      const request = requests.find(r => r.id === body.requestId && r.toId === me.id);
      if (!request) return send(404, { error: 'Friend request not found' });
      await delBlob('req/' + request.fromId + '_' + me.id + '.json');
      if (body.accept) {
        const pair = [me.id, request.fromId].sort();
        await putJson('friend/' + pair.join('_') + '.json',
          { id: 'f-' + sha(pair.join('_')).slice(0, 24), userIds: pair,
            createdAt: nowIso() }, false);
        await pushEvent(request.fromId, 'friend:accepted',
          { user: publicUser(me) });
        const from = (await allUsers()).find(u => u.id === request.fromId);
        await pushEvent(me.id, 'friend:accepted', { user: publicUser(from) });
      }
      return send(200, { ok: true });
    }
    /* conversations */
    if (path === '/api/conversations' && req.method === 'GET') {
      const usersById = new Map((await allUsers()).map(u => [u.id, u]));
      const mine = (await allConvs()).filter(c => c.memberIds.includes(me.id));
      const conversations = [];
      for (const c of mine) conversations.push(await convView(c, me.id, usersById));
      conversations.sort((a, b) =>
        String(b.updatedAt).localeCompare(String(a.updatedAt)));
      return send(200, { conversations });
    }
    if (path === '/api/conversations/dm' && req.method === 'POST') {
      const target = await getUser(body.username);
      if (!target) return send(404, { error: 'User not found' });
      if (target.id === me.id) return send(400, { error: 'Cannot DM yourself' });
      let conv = (await allConvs()).find(c => c.type === 'dm' &&
        c.memberIds.length === 2 && c.memberIds.includes(me.id) &&
        c.memberIds.includes(target.id));
      if (!conv) {
        const id = 'dm-' + sha([me.username, target.username].sort().join('_'))
          .slice(0, 32);
        conv = { id, type: 'dm', title: '', memberIds: [me.id, target.id],
          createdAt: nowIso(), updatedAt: nowIso() };
        if (!await putJson('conv/' + id + '.json', conv, false))
          conv = await getConv(id) || conv;
      }
      await delBlob('convleave/' + conv.id + '/' + me.id + '.json');
      const usersById = new Map((await allUsers()).map(u => [u.id, u]));
      return send(200, { conversation: await convView(conv, me.id, usersById) });
    }
    if (path === '/api/conversations/group' && req.method === 'POST') {
      if (!body.title || !String(body.title).trim())
        return send(400, { error: 'Group title is required' });
      if (!Array.isArray(body.memberUsernames) || !body.memberUsernames.length)
        return send(400, { error: 'memberUsernames must be a non-empty array' });
      const memberIds = [me.id];
      for (const name of body.memberUsernames) {
        const u = await getUser(name);
        if (!u) return send(404, { error: 'User not found: ' + name });
        if (!memberIds.includes(u.id)) memberIds.push(u.id);
      }
      if (memberIds.length < 2)
        return send(400, { error: 'Group needs at least one other member' });
      const conv = { id: crypto.randomUUID(), type: 'group',
        title: String(body.title).trim().slice(0, 100), memberIds,
        createdAt: nowIso(), updatedAt: nowIso() };
      await putJson('conv/' + conv.id + '.json', conv, false);
      const usersById = new Map((await allUsers()).map(u => [u.id, u]));
      return send(201, { conversation: await convView(conv, me.id, usersById) });
    }
    const mConv = path.match(/^\/api\/conversations\/([^/]+)(\/.*)?$/);
    if (mConv) {
      const conv = await getConv(mConv[1]);
      if (!conv) return send(404, { error: 'Conversation not found' });
      if (!conv.memberIds.includes(me.id))
        return send(403, { error: 'Not a member of this conversation' });
      const rest = mConv[2] || '';
      if (rest === '' && req.method === 'DELETE') {
        await putJson('convleave/' + conv.id + '/' + me.id + '.json',
          { conversationId: conv.id, userId: me.id }, true);
        return send(200, { ok: true });
      }
      if (rest === '/messages' && req.method === 'GET') {
        let limit = parseInt(url.searchParams.get('limit') || '100', 10);
        if (!Number.isFinite(limit) || limit <= 0) limit = 100;
        limit = Math.min(limit, 500);
        const all = (await loadMessages(conv.id))
          .filter(m => !hiddenFor(m, me.id));
        return send(200, { messages: all.slice(-limit).map(publicMessage) });
      }
      if (rest === '/messages' && req.method === 'POST') {
        const type = body.type || 'text';
        if (!['text', 'image', 'audio'].includes(type))
          return send(400, { error: 'type must be text, image or audio' });
        let text = null, dataUrl = null;
        if (type === 'text') {
          if (typeof body.text !== 'string' || !body.text.trim())
            return send(400, { error: 'text is required' });
          if (body.text.length > 8000)
            return send(400, { error: 'text too long (max 8000 chars)' });
          text = body.text;
        } else {
          if (typeof body.dataUrl !== 'string' || !body.dataUrl)
            return send(400, { error: 'dataUrl is required for image/audio' });
          if (body.dataUrl.length > MAX_DATA_URL)
            return send(413, { error: 'dataUrl too large (max ~3.4MB)' });
          const prefix = type === 'image' ? 'data:image/' : 'data:audio/';
          if (!body.dataUrl.startsWith(prefix))
            return send(400, { error: 'dataUrl must start with ' + prefix });
          dataUrl = body.dataUrl;
          if (typeof body.text === 'string' && body.text.length <= 8000)
            text = body.text;
        }
        const clientId = typeof body.clientId === 'string' &&
          /^[A-Za-z0-9_-]{8,80}$/.test(body.clientId) ? body.clientId : null;
        const message = { id: clientId || crypto.randomUUID(),
          conversationId: conv.id, senderId: me.id,
          senderUsername: me.username, type, text, dataUrl,
          createdAt: nowIso(),
          deliveredTo: conv.memberIds.filter(id => id !== me.id &&
            Date.now() - (presenceCache.get(id) || 0) < 60000),
          readBy: [me.id], reactions: [], deleted: false, hiddenFor: [] };
        const wrote = await putJson(
          'msg/' + conv.id + '/' + message.id + '.json', message, false);
        if (!wrote) {
          const existing = await getJson(
            'msg/' + conv.id + '/' + message.id + '.json');
          if (existing && existing.senderId === me.id)
            return send(201, { message: publicMessage(existing) });
          return send(409, { error: 'Message id conflict' });
        }
        const view = publicMessage(message);
        for (const id of conv.memberIds) if (id !== me.id)
          await pushEvent(id, 'message:new', { message: view });
        return send(201, { message: view });
      }
      if (rest === '/read' && req.method === 'POST') {
        await putJson('read/' + conv.id + '/' + me.id + '.json',
          { conversationId: conv.id, userId: me.id, at: Date.now() }, true);
        for (const id of conv.memberIds)
          await pushEvent(id, 'message:status',
            { conversationId: conv.id, readBy: me.id });
        return send(200, { ok: true });
      }
      const mMsg = rest.match(/^\/messages\/([^/]+)(\/react)?$/);
      if (mMsg) {
        const all = await loadMessages(conv.id);
        const message = all.find(m => m.id === mMsg[1]);
        if (!message || hiddenFor(message, me.id))
          return send(404, { error: 'Message not found' });
        if (mMsg[2] === '/react' && req.method === 'POST') {
          if (message.deleted)
            return send(400, { error: 'Cannot react to a deleted message' });
          let emoji = typeof body.emoji === 'string' ? body.emoji.trim() : '';
          if (emoji.length > 32) return send(400, { error: 'emoji too long' });
          const mine = message.reactions.find(r => r.username === me.username);
          if (mine && mine.emoji === emoji) emoji = '';
          const rpath = 'react/' + conv.id + '/' + message.id + '_' +
            me.username + '.json';
          if (emoji) await putJson(rpath, { conversationId: conv.id,
            messageId: message.id, username: me.username, emoji }, true);
          else await delBlob(rpath);
          const fresh = (await loadMessages(conv.id))
            .find(m => m.id === message.id) || message;
          const payload = { conversationId: conv.id, messageId: message.id,
            reactions: fresh.reactions };
          for (const id of conv.memberIds)
            await pushEvent(id, 'message:reaction', payload);
          return send(200, { message: publicMessage(fresh),
            reactions: fresh.reactions });
        }
        if (!mMsg[2] && req.method === 'DELETE') {
          const scope = body.scope || url.searchParams.get('scope');
          if (scope !== 'everyone' && scope !== 'me')
            return send(400, { error: "scope must be 'everyone' or 'me'" });
          if (scope === 'everyone') {
            if (message.senderId !== me.id)
              return send(403, { error: 'Only the sender can delete for everyone' });
            await putJson('del/' + conv.id + '/' + message.id + '.json',
              { conversationId: conv.id, messageId: message.id }, true);
            for (const id of conv.memberIds)
              await pushEvent(id, 'message:deleted',
                { conversationId: conv.id, messageId: message.id,
                  scope: 'everyone' });
            return send(200, { ok: true,
              message: publicMessage({ ...message, deleted: true }) });
          }
          await putJson('hidden/' + conv.id + '/' + message.id + '_' +
            me.id + '.json', { conversationId: conv.id,
              messageId: message.id, userId: me.id }, true);
          return send(200, { ok: true });
        }
      }
    }
    if (path === '/api/calls' && req.method === 'GET') {
      const map = new Map();
      for (const c of (await legacy()).calls) map.set(c.id, c);
      for (const c of await listJson('call/')) map.set(c.id, c);
      const hide = await getJson('callhide/' + me.id + '.json');
      const usersById = new Map((await allUsers()).map(u => [u.id, u]));
      const calls = [...map.values()]
        .filter(c => c.callerId === me.id || c.calleeId === me.id)
        .filter(c => !hide || Date.parse(c.startedAt) > hide.at)
        .sort((a, b) => String(b.startedAt).localeCompare(String(a.startedAt)))
        .map(c => {
          const outgoing = c.callerId === me.id;
          const peer = usersById.get(outgoing ? c.calleeId : c.callerId);
          return { id: c.id, peerUsername: peer ? peer.username : '',
            video: !!c.video, direction: outgoing ? 'outgoing' : 'incoming',
            status: c.status, startedAt: c.startedAt,
            endedAt: c.endedAt || null };
        });
      return send(200, { calls });
    }
    if (path === '/api/calls' && req.method === 'DELETE') {
      await putJson('callhide/' + me.id + '.json', { at: Date.now() }, true);
      return send(200, { ok: true });
    }
    return send(404, { error: 'Not found' });
  } catch (e) {
    console.error(e);
    return send(500, { error: 'Internal server error' });
  }
};

module.exports = handler;
if (require.main === module) {
  const http = require('http');
  const server = http.createServer((req, res) => {
    res.status = code => { res.statusCode = code; return res; };
    res.json = obj => { res.setHeader('Content-Type', 'application/json');
      res.end(JSON.stringify(obj)); return res; };
    handler(req, res).catch(e => { console.error(e);
      if (!res.headersSent) { res.statusCode = 500;
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify({ error: 'Internal server error' })); } });
  });
  const PORT = process.env.PORT || 3000;
  server.listen(PORT, () => console.log('LOCKUP backend v' + VERSION + ' on ' + PORT));
}
