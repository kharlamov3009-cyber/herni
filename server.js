'use strict';

const path = require('node:path');
const fs = require('node:fs');
const crypto = require('node:crypto');
const express = require('express');
const helmet = require('helmet');
const jwt = require('jsonwebtoken');
const rateLimit = require('express-rate-limit');
const admin = require('firebase-admin');

const app = express();
const ROOT = __dirname;
const PORT = Number(process.env.PORT || 3000);
const PROJECT_ID = process.env.FIREBASE_PROJECT_ID || 'herni-6aef0';
const COOKIE = 'black_seduction_session';
const SESSION_TTL = 12 * 60 * 60;
const TAG_RE = /^[\p{L}\p{N}_.-]{2,32}$/u;

app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: false, crossOriginEmbedderPolicy: false }));
app.use(express.json({ limit: '1mb' }));

function normalizeTag(value) {
  return String(value || '').normalize('NFC').trim().replace(/^[@#]+/, '').toLocaleLowerCase('ru-RU');
}
function validTag(value) { return TAG_RE.test(normalizeTag(value)); }
function safeText(value, max) { return String(value || '').trim().slice(0, max || 80); }
function firebaseConfigured() {
  return Boolean(process.env.FIREBASE_SERVICE_ACCOUNT_JSON || process.env.GOOGLE_APPLICATION_CREDENTIALS);
}
function getFirebase() {
  if (!firebaseConfigured()) {
    const e = new Error('Firebase Admin credentials are not configured.');
    e.code = 'FIREBASE_NOT_CONFIGURED';
    throw e;
  }
  if (!admin.apps.length) {
    let credential;
    if (process.env.FIREBASE_SERVICE_ACCOUNT_JSON) {
      let serviceAccount;
      try { serviceAccount = JSON.parse(process.env.FIREBASE_SERVICE_ACCOUNT_JSON); }
      catch (_) {
        const e = new Error('FIREBASE_SERVICE_ACCOUNT_JSON is invalid JSON.');
        e.code = 'FIREBASE_CREDENTIALS_INVALID';
        throw e;
      }
      if (!serviceAccount.project_id) serviceAccount.project_id = PROJECT_ID;
      credential = admin.credential.cert(serviceAccount);
    } else if (process.env.GOOGLE_APPLICATION_CREDENTIALS) {
      const credentialPath = process.env.GOOGLE_APPLICATION_CREDENTIALS;
      let serviceAccount;
      try {
        serviceAccount = JSON.parse(fs.readFileSync(credentialPath, 'utf8'));
      } catch (error) {
        const e = new Error(error && error.code === 'ENOENT'
          ? 'Firebase Secret File not found at GOOGLE_APPLICATION_CREDENTIALS path.'
          : 'Firebase Secret File is not valid JSON.');
        e.code = error && error.code === 'ENOENT'
          ? 'FIREBASE_SECRET_FILE_NOT_FOUND'
          : 'FIREBASE_SECRET_FILE_INVALID';
        throw e;
      }
      if (!serviceAccount || serviceAccount.type !== 'service_account') {
        const e = new Error('Firebase key must be a service account JSON file.');
        e.code = 'FIREBASE_SERVICE_ACCOUNT_TYPE_INVALID';
        throw e;
      }
      if (serviceAccount.project_id !== PROJECT_ID) {
        const e = new Error('Firebase key project_id does not match FIREBASE_PROJECT_ID.');
        e.code = 'FIREBASE_PROJECT_MISMATCH';
        throw e;
      }
      if (typeof serviceAccount.client_email !== 'string' ||
          typeof serviceAccount.private_key !== 'string' ||
          !serviceAccount.private_key.includes('-----BEGIN PRIVATE KEY-----')) {
        const e = new Error('Firebase service account JSON is missing client_email or a valid private_key.');
        e.code = 'FIREBASE_SERVICE_ACCOUNT_FIELDS_INVALID';
        throw e;
      }
      credential = admin.credential.cert(serviceAccount);
    } else {
      credential = admin.credential.applicationDefault();
    }
    admin.initializeApp({ credential, projectId: PROJECT_ID });
  }
  return { auth: admin.auth(), db: admin.firestore() };
}
function sessionSecret() {
  const secret = process.env.SESSION_SECRET || '';
  if (secret.length < 32) {
    const e = new Error('SESSION_SECRET must contain at least 32 characters.');
    e.code = 'SESSION_SECRET_NOT_CONFIGURED';
    throw e;
  }
  return secret;
}
function setSession(res, user) {
  const token = jwt.sign({
    sub: user.uid,
    role: user.role,
    tag: user.tag,
    name: user.name || ''
  }, sessionSecret(), { expiresIn: SESSION_TTL });
  res.cookie(COOKIE, token, {
    httpOnly: true,
    secure: process.env.NODE_ENV === 'production',
    sameSite: 'lax',
    path: '/',
    maxAge: SESSION_TTL * 1000
  });
}
function readSession(req) {
  const header = String(req.headers.authorization || '');
  const bearer = header.startsWith('Bearer ') ? header.slice(7) : '';
  const token = req.cookies[COOKIE] || bearer;
  if (!token) return null;
  try { return jwt.verify(token, sessionSecret()); } catch (_) { return null; }
}
app.use((req, _res, next) => {
  req.cookies = Object.create(null);
  for (const part of String(req.headers.cookie || '').split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    const k = part.slice(0, i).trim();
    const v = part.slice(i + 1).trim();
    try { req.cookies[k] = decodeURIComponent(v); } catch (_) { req.cookies[k] = v; }
  }
  next();
});
const loginLimit = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  message: { error: 'Слишком много попыток входа. Попробуй позже.' }
});
const bootstrapLimit = rateLimit({ windowMs: 60 * 60 * 1000, limit: 5, standardHeaders: 'draft-7', legacyHeaders: false });

function requireAuth(req, res, next) {
  const user = readSession(req);
  if (!user) return res.status(401).json({ error: 'Требуется авторизация.' });
  req.user = user;
  next();
}
function requireOwner(req, res, next) {
  requireAuth(req, res, () => {
    if (req.user.role !== 'owner') return res.status(403).json({ error: 'Недостаточно прав.' });
    next();
  });
}
function hashPassword(password, salt) { return crypto.scryptSync(password, salt, 64); }
function matchesPassword(password, salt, expectedHex) {
  if (typeof password !== 'string' || typeof expectedHex !== 'string') return false;
  const expected = Buffer.from(expectedHex, 'hex');
  if (expected.length !== 64) return false;
  return crypto.timingSafeEqual(hashPassword(password, salt), expected);
}
function asyncRoute(handler) {
  return (req, res, next) => Promise.resolve(handler(req, res, next)).catch(next);
}

app.get('/healthz', (_req, res) => res.json({
  ok: true, app: 'black-seduction', firebaseConfigured: firebaseConfigured(),
  timestamp: new Date().toISOString()
}));
app.get('/api/status', (_req, res) => res.json({
  app: 'Черный Соблазн',
  backend: 'online',
  firebaseProject: PROJECT_ID,
  firebaseAdminConfigured: firebaseConfigured(),
  authentication: 'server-side tag/password',
  version: '1.0.0'
}));


function requireUser(req, res, next) {
  requireAuth(req, res, () => {
    if (req.user.role !== 'user') return res.status(403).json({ error: 'Этот раздел доступен только пользователю.' });
    next();
  });
}
function publicAccount(doc) {
  const x = doc.data();
  return {
    id: doc.id, uid: doc.id, tag: x.tag, name: x.name || '', role: x.role,
    category: x.category || '', active: Boolean(x.active),
    banned: Boolean(x.banned), dismissed: Boolean(x.dismissed),
    normMessagesTarget: Number(x.normMessagesTarget || 300),
    normUsersTarget: Number(x.normUsersTarget || 5),
    normMessagesDone: Number(x.normMessagesDone || 0),
    normUsersDone: Number(x.normUsersDone || 0),
    warnings: Array.isArray(x.warnings) ? x.warnings : []
  };
}
function jsonClone(value, fallback) {
  try { return JSON.parse(JSON.stringify(value)); } catch (_) { return fallback; }
}
function normalizeProfile(input) {
  const x = input && typeof input === 'object' ? input : {};
  return {
    alias: safeText(x.alias, 32),
    avatar: ['🥀','🐾','🌙','❄️','🦇','🎄','🖤','✨','🐱','⭐'].includes(x.avatar) ? x.avatar : '🥀',
    quietHours: safeText(x.quietHours, 32) || '22:00–08:00',
    privateNote: safeText(x.privateNote, 1200),
    preference: safeText(x.preference, 80) || 'Любой администратор',
    dataExported: Math.max(0, Math.min(100000, Number(x.dataExported) || 0)),
    selectedCategory: ['Общение','Поддержка','Универсал'].includes(x.selectedCategory) ? x.selectedCategory : '',
    selectedAdminId: safeText(x.selectedAdminId, 128),
    activeDialogId: safeText(x.activeDialogId, 160),
    lastFinishedDialogId: safeText(x.lastFinishedDialogId, 160),
    completedTasks: Array.isArray(x.completedTasks) ? x.completedTasks.filter(v => ['rules','profile','contact','review'].includes(v)).slice(0, 20) : []
  };
}
function workspaceRef(db) { return db.collection('workspaceData').doc('main'); }
function cleanWorkspace(input) {
  const x = input && typeof input === 'object' ? input : {};
  const allowed = ['dialogs','rests','complaints','reviews','norms','antiSpam','adminWork','system','audit','admin'];
  const out = {};
  for (const key of allowed) {
    if (x[key] !== undefined) out[key] = jsonClone(x[key], null);
  }
  if (Array.isArray(out.dialogs)) out.dialogs = out.dialogs.slice(-500);
  if (Array.isArray(out.rests)) out.rests = out.rests.slice(-500);
  if (Array.isArray(out.complaints)) out.complaints = out.complaints.slice(-500);
  if (Array.isArray(out.reviews)) out.reviews = out.reviews.slice(-1000);
  if (Array.isArray(out.audit)) out.audit = out.audit.slice(-500);
  if (JSON.stringify(out).length > 700000) {
    const e = new Error('Рабочие данные слишком велики для одного сохранения.');
    e.code = 'WORKSPACE_TOO_LARGE';
    throw e;
  }
  return out;
}

app.get('/api/auth/bootstrap-status', asyncRoute(async (_req, res) => {
  const { db } = getFirebase();
  const found = await db.collection('accounts').where('role', '==', 'owner').limit(1).get();
  res.json({ ownerExists: !found.empty });
}));

app.post('/api/auth/register-user', loginLimit, asyncRoute(async (req, res) => {
  const tag = safeText(req.body && req.body.tag, 32);
  const password = String(req.body && req.body.password || '');
  const name = safeText(req.body && req.body.name, 80);
  if (!validTag(tag)) return res.status(400).json({ error: 'Тег должен содержать 2–32 буквы или цифры.' });
  if (!name) return res.status(400).json({ error: 'Укажи имя для профиля.' });
  if (password.length < 10 || password.length > 200) {
    return res.status(400).json({ error: 'Пароль должен содержать от 10 до 200 символов.' });
  }
  const { auth, db } = getFirebase();
  const normalizedTag = normalizeTag(tag);
  const duplicate = await db.collection('accounts').where('normalizedTag', '==', normalizedTag).limit(1).get();
  if (!duplicate.empty) return res.status(409).json({ error: 'Этот тег уже занят.' });
  const created = await auth.createUser({ displayName: name });
  const salt = crypto.randomBytes(16).toString('hex');
  try {
    await db.collection('accounts').doc(created.uid).create({
      uid: created.uid, tag: tag, normalizedTag: normalizedTag, name: name,
      role: 'user', category: '', active: true, banned: false, dismissed: false,
      salt: salt, passwordHash: hashPassword(password, salt).toString('hex'),
      createdAt: admin.firestore.FieldValue.serverTimestamp(),
      updatedAt: admin.firestore.FieldValue.serverTimestamp()
    });
    await auth.setCustomUserClaims(created.uid, { role: 'user', tag: tag });
  } catch (error) {
    try { await auth.deleteUser(created.uid); } catch (_) {}
    throw error;
  }
  const user = { uid: created.uid, role: 'user', tag: tag, name: name };
  setSession(res, user);
  res.status(201).json({ ok: true, user: user });
}));

app.get('/api/public/admins', asyncRoute(async (_req, res) => {
  const { db } = getFirebase();
  const snapshot = await db.collection('accounts').where('role', '==', 'admin').limit(250).get();
  const admins = snapshot.docs
    .filter(doc => {
      const x = doc.data();
      return Boolean(x.active) && !x.banned && !x.dismissed;
    })
    .map(doc => {
      const x = doc.data();
      return {
        id: doc.id, uid: doc.id, tag: x.tag,
        name: x.name || '', role: 'admin', category: x.category || ''
      };
    });
  res.json({ admins: admins });
}));

app.get('/api/user/workspace', requireUser, asyncRoute(async (req, res) => {
  const { db } = getFirebase();
  const uid = req.user.sub;
  const [profileSnap, workspaceSnap] = await Promise.all([
    db.collection('userProfiles').doc(uid).get(),
    workspaceRef(db).get()
  ]);
  const shared = workspaceSnap.exists ? workspaceSnap.data() : {};
  const dialogs = Array.isArray(shared.dialogs) ? shared.dialogs.filter(x => x && x.userUid === uid) : [];
  const reviews = Array.isArray(shared.reviews) ? shared.reviews.filter(x => x && x.userUid === uid) : [];
  const complaints = Array.isArray(shared.complaints) ? shared.complaints.filter(x => x && x.userUid === uid) : [];
  res.json({
    profile: profileSnap.exists ? normalizeProfile(profileSnap.data()) : normalizeProfile({}),
    dialogs: dialogs, reviews: reviews, complaints: complaints
  });
}));

app.put('/api/user/workspace', requireUser, asyncRoute(async (req, res) => {
  const { db } = getFirebase();
  const uid = req.user.sub;
  const profile = normalizeProfile(req.body && req.body.profile);
  const profileRef = db.collection('userProfiles').doc(uid);
  await profileRef.set({ ...profile, updatedAt: admin.firestore.FieldValue.serverTimestamp() }, { merge: true });

  const ref = workspaceRef(db);
  await db.runTransaction(async tx => {
    const snap = await tx.get(ref);
    const current = snap.exists ? snap.data() : {};
    const dialogs = Array.isArray(current.dialogs) ? current.dialogs.slice() : [];
    const reviews = Array.isArray(current.reviews) ? current.reviews.slice() : [];
    const complaints = Array.isArray(current.complaints) ? current.complaints.slice() : [];
    const incomingDialogs = Array.isArray(req.body && req.body.dialogs) ? req.body.dialogs.slice(-50) : [];
    for (const raw of incomingDialogs) {
      if (!raw || typeof raw !== 'object') continue;
      const id = safeText(raw.id, 160);
      if (!id) continue;
      const index = dialogs.findIndex(x => x && String(x.id) === id && x.userUid === uid);
      if (index < 0) {
        const adminUid = safeText(raw.adminId, 128);
        if (!adminUid) continue;
        const adminSnap = await tx.get(db.collection('accounts').doc(adminUid));
        if (!adminSnap.exists) continue;
        const adminData = adminSnap.data();
        if (adminData.role !== 'admin' || !adminData.active || adminData.banned || adminData.dismissed) continue;
        const messages = (Array.isArray(raw.messages) ? raw.messages : []).slice(-200).map(m => ({
          id: safeText(m && m.id, 160), role: 'user', sender: 'ПЗ',
          text: safeText(m && m.text, 1500), at: safeText(m && m.at, 80),
          userAlias: safeText(profile.alias, 32),
          attachments: Array.isArray(m && m.attachments) ? m.attachments.slice(0, 8).map(a => ({
            id: safeText(a && a.id, 160), name: safeText(a && a.name, 160),
            type: safeText(a && a.type, 120), size: Math.max(0, Number(a && a.size) || 0),
            kind: safeText(a && a.kind, 20)
          })) : []
        }));
        dialogs.push({
          id: id, title: safeText(raw.title, 160), userId: uid, userUid: uid,
          userName: safeText(profile.alias, 32), userAlias: safeText(profile.alias, 32),
          adminId: adminUid, adminTag: safeText(adminData.tag, 32),
          category: safeText(adminData.category, 40), status: 'open',
          source: 'black-seduction-site', createdAt: safeText(raw.createdAt, 80) || new Date().toISOString(),
          updatedAt: new Date().toISOString(), messages: messages
        });
        continue;
      }
      const existing = dialogs[index];
      const known = new Set((Array.isArray(existing.messages) ? existing.messages : []).map(m => String(m && m.id || '')));
      const appended = (Array.isArray(raw.messages) ? raw.messages : []).filter(m =>
        m && m.role === 'user' && m.id && !known.has(String(m.id))
      ).slice(-200).map(m => ({
        id: safeText(m.id, 160), role: 'user', sender: 'ПЗ',
        text: safeText(m.text, 1500), at: safeText(m.at, 80),
        userAlias: safeText(profile.alias, 32),
        attachments: Array.isArray(m.attachments) ? m.attachments.slice(0, 8).map(a => ({
          id: safeText(a && a.id, 160), name: safeText(a && a.name, 160),
          type: safeText(a && a.type, 120), size: Math.max(0, Number(a && a.size) || 0),
          kind: safeText(a && a.kind, 20)
        })) : []
      }));
      existing.messages = (Array.isArray(existing.messages) ? existing.messages : []).concat(appended).slice(-300);
      if (['closed','completed'].includes(String(raw.status || '').toLowerCase())) {
        existing.status = 'closed';
        existing.closedAt = safeText(raw.closedAt, 80) || new Date().toISOString();
        existing.closedBy = 'ПЗ';
      }
      existing.updatedAt = new Date().toISOString();
      dialogs[index] = existing;
    }
    const incomingReviews = Array.isArray(req.body && req.body.reviews) ? req.body.reviews.slice(-100) : [];
    for (const r of incomingReviews) {
      if (!r || typeof r !== 'object' || !r.id || reviews.some(x => x && x.id === r.id)) continue;
      reviews.push({
        id: safeText(r.id, 160), userUid: uid,
        dialogId: safeText(r.dialogId, 160), adminId: safeText(r.adminId, 128),
        rating: Math.max(1, Math.min(5, Number(r.rating) || 5)),
        text: safeText(r.text, 1200), from: safeText(profile.alias, 32),
        createdAt: safeText(r.createdAt, 80) || new Date().toISOString(), visible: true
      });
    }
    const incomingComplaints = Array.isArray(req.body && req.body.complaints) ? req.body.complaints.slice(-100) : [];
    for (const c of incomingComplaints) {
      if (!c || typeof c !== 'object' || !c.id || complaints.some(x => x && x.id === c.id)) continue;
      complaints.push({
        id: safeText(c.id, 160), userUid: uid,
        adminId: safeText(c.adminId, 128), text: safeText(c.text, 1500),
        category: safeText(c.category, 80), from: safeText(profile.alias, 32),
        createdAt: safeText(c.createdAt, 80) || new Date().toISOString(), status: 'new'
      });
    }
    tx.set(ref, {
      dialogs: dialogs.slice(-500), reviews: reviews.slice(-1000), complaints: complaints.slice(-500),
      updatedAt: admin.firestore.FieldValue.serverTimestamp()
    }, { merge: true });
  });
  res.json({ ok: true });
}));

app.get('/api/owner/workspace', requireOwner, asyncRoute(async (_req, res) => {
  const { db } = getFirebase();
  const snap = await workspaceRef(db).get();
  res.json({ workspace: snap.exists ? cleanWorkspace(snap.data()) : {} });
}));
app.put('/api/owner/workspace', requireOwner, asyncRoute(async (req, res) => {
  const { db } = getFirebase();
  const incoming = cleanWorkspace(req.body && req.body.workspace);
  const ref = workspaceRef(db);
  await db.runTransaction(async tx => {
    const snap = await tx.get(ref);
    const current = snap.exists ? snap.data() : {};
    const merged = { ...incoming };

    const mergeRecords = (existingRows, incomingRows, mergeMessages) => {
      const byId = new Map((Array.isArray(existingRows) ? existingRows : [])
        .filter(x => x && x.id).map(x => [String(x.id), x]));
      for (const row of (Array.isArray(incomingRows) ? incomingRows : [])) {
        if (!row || !row.id) continue;
        const id = String(row.id);
        const previous = byId.get(id);
        if (!previous) { byId.set(id, row); continue; }
        if (!mergeMessages) { byId.set(id, { ...previous, ...row }); continue; }
        const seen = new Set();
        const messages = [];
        for (const message of [
          ...(Array.isArray(previous.messages) ? previous.messages : []),
          ...(Array.isArray(row.messages) ? row.messages : [])
        ]) {
          const key = String(message && message.id || JSON.stringify(message));
          if (!seen.has(key)) { seen.add(key); messages.push(message); }
        }
        byId.set(id, { ...previous, ...row, messages: messages.slice(-300) });
      }
      return Array.from(byId.values());
    };

    for (const [key, mergeMessages] of [
      ['dialogs', true], ['rests', false], ['complaints', false], ['reviews', false]
    ]) {
      if (incoming[key] !== undefined) {
        merged[key] = mergeRecords(current[key], incoming[key], mergeMessages).slice(
          key === 'reviews' ? -1000 : -500
        );
      }
    }
    for (const key of ['adminWork', 'norms']) {
      if (incoming[key] && typeof incoming[key] === 'object') {
        merged[key] = { ...(current[key] || {}), ...incoming[key] };
      }
    }
    tx.set(ref, {
      ...merged, updatedAt: admin.firestore.FieldValue.serverTimestamp()
    }, { merge: true });
  });
  res.json({ ok: true });
}));

app.get('/api/admin/workspace', requireAuth, asyncRoute(async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Этот раздел доступен только администратору.' });
  const { db } = getFirebase();
  const [accountSnap, workspaceSnap] = await Promise.all([
    db.collection('accounts').doc(req.user.sub).get(), workspaceRef(db).get()
  ]);
  if (!accountSnap.exists) return res.status(401).json({ error: 'Аккаунт не найден.' });
  const account = accountSnap.data();
  if (!account.active || account.banned || account.dismissed) return res.status(403).json({ error: 'Доступ к аккаунту ограничен.' });
  const shared = workspaceSnap.exists ? workspaceSnap.data() : {};
  const tag = normalizeTag(account.tag);
  const owns = d => d && (
    String(d.adminId || '') === req.user.sub ||
    normalizeTag(d.adminTag || '') === tag ||
    normalizeTag(d.admin_id || '') === tag
  );
  res.json({
    dialogs: (Array.isArray(shared.dialogs) ? shared.dialogs : []).filter(owns),
    rests: (Array.isArray(shared.rests) ? shared.rests : []).filter(x => x && String(x.adminId) === req.user.sub),
    reviews: (Array.isArray(shared.reviews) ? shared.reviews : []).filter(x => x && String(x.adminId) === req.user.sub),
    adminWork: shared.adminWork && shared.adminWork[req.user.sub] ? { [req.user.sub]: shared.adminWork[req.user.sub] } : {},
    norms: shared.norms && shared.norms[req.user.sub] ? { [req.user.sub]: shared.norms[req.user.sub] } : {}
  });
}));
app.put('/api/admin/workspace', requireAuth, asyncRoute(async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Этот раздел доступен только администратору.' });
  const { db } = getFirebase();
  const accountSnap = await db.collection('accounts').doc(req.user.sub).get();
  if (!accountSnap.exists) return res.status(401).json({ error: 'Аккаунт не найден.' });
  const account = accountSnap.data();
  if (!account.active || account.banned || account.dismissed) return res.status(403).json({ error: 'Доступ к аккаунту ограничен.' });
  const ref = workspaceRef(db);
  await db.runTransaction(async tx => {
    const snap = await tx.get(ref);
    const shared = snap.exists ? snap.data() : {};
    const dialogs = Array.isArray(shared.dialogs) ? shared.dialogs.slice() : [];
    const tag = normalizeTag(account.tag);
    const owns = d => d && (
      String(d.adminId || '') === req.user.sub ||
      normalizeTag(d.adminTag || '') === tag ||
      normalizeTag(d.admin_id || '') === tag
    );
    for (const raw of (Array.isArray(req.body && req.body.dialogs) ? req.body.dialogs : []).slice(-250)) {
      if (!raw || !raw.id) continue;
      const index = dialogs.findIndex(d => d && String(d.id) === String(raw.id) && owns(d));
      if (index < 0) continue;
      const current = dialogs[index];
      const known = new Set((Array.isArray(current.messages) ? current.messages : []).map(m => String(m && m.id || '')));
      const appended = (Array.isArray(raw.messages) ? raw.messages : []).filter(m =>
        m && m.role === 'admin' && m.id && !known.has(String(m.id))
      ).slice(-200).map(m => ({
        id: safeText(m.id, 160), role: 'admin', sender: safeText(account.name, 80) || 'Администратор',
        text: safeText(m.text, 1500), at: safeText(m.at, 80),
        attachments: Array.isArray(m.attachments) ? m.attachments.slice(0, 8).map(a => ({
          id: safeText(a && a.id, 160), name: safeText(a && a.name, 160),
          type: safeText(a && a.type, 120), size: Math.max(0, Number(a && a.size) || 0),
          kind: safeText(a && a.kind, 20)
        })) : []
      }));
      current.messages = (Array.isArray(current.messages) ? current.messages : []).concat(appended).slice(-300);
      current.updatedAt = new Date().toISOString();
      dialogs[index] = current;
    }
    const adminWork = Object.assign({}, shared.adminWork || {});
    if (req.body && req.body.adminWork && typeof req.body.adminWork === 'object') {
      adminWork[req.user.sub] = jsonClone(req.body.adminWork, {});
    }
    const rests = Array.isArray(shared.rests) ? shared.rests.slice() : [];
    for (const raw of (Array.isArray(req.body && req.body.rests) ? req.body.rests : []).slice(-100)) {
      if (!raw || !raw.id || rests.some(x => x && x.id === raw.id)) continue;
      rests.push({
        id: safeText(raw.id, 160), adminId: req.user.sub,
        date: safeText(raw.date || raw.period, 32), period: safeText(raw.period || raw.date, 32),
        reason: safeText(raw.reason, 700), createdAt: safeText(raw.createdAt, 80) || new Date().toISOString(),
        status: 'pending'
      });
    }
    tx.set(ref, {
      dialogs: dialogs.slice(-500), rests: rests.slice(-500),
      adminWork: adminWork, updatedAt: admin.firestore.FieldValue.serverTimestamp()
    }, { merge: true });
  });
  res.json({ ok: true });
}));

app.post('/api/auth/bootstrap-owner', bootstrapLimit, asyncRoute(async (req, res) => {
  const expectedSecret = process.env.OWNER_BOOTSTRAP_SECRET || '';
  const supplied = String(req.headers['x-owner-bootstrap-secret'] || '');
  const a = Buffer.from(expectedSecret);
  const b = Buffer.from(supplied);
  if (a.length < 24) return res.status(503).json({ error: 'Первичная настройка владельца не включена в Render.' });
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return res.status(403).json({ error: 'Неверный ключ первичной настройки.' });
  }

  const tag = safeText(req.body && req.body.tag, 32);
  const password = String(req.body && req.body.password || '');
  const name = safeText(req.body && req.body.name || 'Владелец', 80);
  if (!validTag(tag)) return res.status(400).json({ error: 'Некорректный тег владельца.' });
  if (password.length < 10 || password.length > 200) {
    return res.status(400).json({ error: 'Пароль должен содержать от 10 до 200 символов.' });
  }

  const { auth, db } = getFirebase();
  const existingOwner = await db.collection('accounts').where('role', '==', 'owner').limit(1).get();
  if (!existingOwner.empty) return res.status(409).json({ error: 'Владелец уже зарегистрирован.' });
  const normalizedTag = normalizeTag(tag);
  const duplicate = await db.collection('accounts').where('normalizedTag', '==', normalizedTag).limit(1).get();
  if (!duplicate.empty) return res.status(409).json({ error: 'Этот тег уже занят.' });

  let uid = safeText(process.env.OWNER_FIREBASE_UID, 128);
  if (uid) {
    try { await auth.getUser(uid); }
    catch (e) {
      if (e.code !== 'auth/user-not-found') throw e;
      await auth.createUser({ uid: uid, displayName: name });
    }
  } else {
    uid = (await auth.createUser({ displayName: name })).uid;
  }

  const salt = crypto.randomBytes(16).toString('hex');
  await db.collection('accounts').doc(uid).create({
    uid: uid, tag: tag, normalizedTag: normalizedTag, name: name,
    role: 'owner', category: 'Владелец', active: true, banned: false, dismissed: false,
    salt: salt, passwordHash: hashPassword(password, salt).toString('hex'),
    createdAt: admin.firestore.FieldValue.serverTimestamp(),
    updatedAt: admin.firestore.FieldValue.serverTimestamp()
  });
  await db.collection('system').doc('settings').set({
    ownerUid: uid, ownerTag: tag, createdAt: admin.firestore.FieldValue.serverTimestamp()
  }, { merge: true });
  await auth.setCustomUserClaims(uid, { role: 'owner', tag: tag });
  setSession(res, { uid: uid, role: 'owner', tag: tag, name: name });
  return res.status(201).json({ ok: true, user: { uid: uid, role: 'owner', tag: tag, name: name } });
}));

app.post('/api/auth/login', loginLimit, asyncRoute(async (req, res) => {
  const tag = safeText(req.body && req.body.tag, 32);
  const password = String(req.body && req.body.password || '');
  if (!validTag(tag) || !password || password.length > 200) {
    return res.status(400).json({ error: 'Проверь тег и пароль.' });
  }
  const { db } = getFirebase();
  const found = await db.collection('accounts').where('normalizedTag', '==', normalizeTag(tag)).limit(1).get();
  if (found.empty) return res.status(401).json({ error: 'Неверный тег или пароль.' });
  const doc = found.docs[0];
  const account = doc.data();
  if (!account.active || account.banned || account.dismissed) {
    return res.status(403).json({ error: 'Доступ к аккаунту ограничен. Обратись к владельцу.' });
  }
  if (!matchesPassword(password, account.salt, account.passwordHash)) {
    return res.status(401).json({ error: 'Неверный тег или пароль.' });
  }
  const user = { uid: doc.id, role: account.role, tag: account.tag, name: account.name || '' };
  setSession(res, user);
  res.json({ ok: true, user: user });
}));

app.get('/api/auth/me', requireAuth, (req, res) => res.json({
  ok: true,
  user: { uid: req.user.sub, role: req.user.role, tag: req.user.tag, name: req.user.name || '' }
}));
app.post('/api/auth/logout', (_req, res) => {
  res.clearCookie(COOKIE, {
    httpOnly: true, secure: process.env.NODE_ENV === 'production',
    sameSite: 'lax', path: '/'
  });
  res.json({ ok: true });
});

app.get('/api/owner/accounts', requireOwner, asyncRoute(async (_req, res) => {
  const { db } = getFirebase();
  const snapshot = await db.collection('accounts').where('role', '==', 'admin').limit(250).get();
  const accounts = snapshot.docs.map(doc => {
    const x = doc.data();
    return {
      uid: doc.id, tag: x.tag, name: x.name || '', role: x.role,
      category: x.category || '', active: Boolean(x.active),
      banned: Boolean(x.banned), dismissed: Boolean(x.dismissed),
      normMessagesTarget: Number(x.normMessagesTarget || 300),
      normUsersTarget: Number(x.normUsersTarget || 5),
      normMessagesDone: Number(x.normMessagesDone || 0), normUsersDone: Number(x.normUsersDone || 0),
      warnings: Array.isArray(x.warnings) ? x.warnings : []
    };
  });
  res.json({ accounts: accounts });
}));

app.post('/api/owner/admins', requireOwner, asyncRoute(async (req, res) => {
  const tag = safeText(req.body && req.body.tag, 32);
  const password = String(req.body && req.body.password || '');
  const name = safeText(req.body && req.body.name, 80);
  const category = safeText(req.body && req.body.category || 'Универсал', 40);
  const messages = Math.max(1, Math.min(100000, Number(req.body && req.body.normMessagesTarget || 300)));
  const users = Math.max(1, Math.min(10000, Number(req.body && req.body.normUsersTarget || 5)));
  if (!validTag(tag) || !name) return res.status(400).json({ error: 'Проверь тег и имя администратора.' });
  if (password.length < 10 || password.length > 200) {
    return res.status(400).json({ error: 'Пароль должен содержать от 10 до 200 символов.' });
  }
  const { auth, db } = getFirebase();
  const normalizedTag = normalizeTag(tag);
  const duplicate = await db.collection('accounts').where('normalizedTag', '==', normalizedTag).limit(1).get();
  if (!duplicate.empty) return res.status(409).json({ error: 'Этот тег уже занят.' });
  const created = await auth.createUser({ displayName: name });
  const salt = crypto.randomBytes(16).toString('hex');
  await db.collection('accounts').doc(created.uid).create({
    uid: created.uid, tag: tag, normalizedTag: normalizedTag, name: name,
    role: 'admin', category: category, active: true, banned: false, dismissed: false,
    normMessagesTarget: messages, normUsersTarget: users, normMessagesDone: 0, normUsersDone: 0,
    warnings: [], salt: salt, passwordHash: hashPassword(password, salt).toString('hex'),
    createdAt: admin.firestore.FieldValue.serverTimestamp(),
    updatedAt: admin.firestore.FieldValue.serverTimestamp()
  });
  await auth.setCustomUserClaims(created.uid, { role: 'admin', tag: tag });
  res.status(201).json({ ok: true, account: {
    uid: created.uid, tag: tag, name: name, role: 'admin', category: category,
    normMessagesTarget: messages, normUsersTarget: users, active: true
  }});
}));

app.patch('/api/owner/accounts/:uid/status', requireOwner, asyncRoute(async (req, res) => {
  const uid = safeText(req.params.uid, 128);
  const updates = {};
  ['active', 'banned', 'dismissed'].forEach(key => {
    if (typeof req.body[key] === 'boolean') updates[key] = req.body[key];
  });
  if (Array.isArray(req.body.warnings)) {
    updates.warnings = req.body.warnings.slice(0, 30).map(w => ({
      reason: safeText(w && w.reason, 500), at: safeText(w && w.at, 80), by: safeText(w && w.by, 80)
    }));
  }
  ['normMessagesTarget', 'normUsersTarget', 'normMessagesDone', 'normUsersDone'].forEach(key => {
    if (Number.isFinite(Number(req.body[key])) && req.body[key] !== '') {
      updates[key] = Math.max(0, Math.min(1000000, Number(req.body[key])));
    }
  });
  if (!Object.keys(updates).length) return res.status(400).json({ error: 'Нет изменений.' });
  const { auth, db } = getFirebase();
  const ref = db.collection('accounts').doc(uid);
  const snap = await ref.get();
  if (!snap.exists) return res.status(404).json({ error: 'Аккаунт не найден.' });
  const old = snap.data();
  if (old.role === 'owner') return res.status(403).json({ error: 'Нельзя менять статус владельца.' });
  await ref.update({ ...updates, updatedAt: admin.firestore.FieldValue.serverTimestamp() });
  await auth.setCustomUserClaims(uid, {
    role: old.role, tag: old.tag,
    active: updates.active === undefined ? Boolean(old.active) : updates.active,
    banned: updates.banned === undefined ? Boolean(old.banned) : updates.banned,
    dismissed: updates.dismissed === undefined ? Boolean(old.dismissed) : updates.dismissed
  });
  res.json({ ok: true });
}));

app.post('/api/owner/accounts/:uid/reset-password', requireOwner, asyncRoute(async (req, res) => {
  const uid = safeText(req.params.uid, 128);
  const { db } = getFirebase();
  const ref = db.collection('accounts').doc(uid);
  const snap = await ref.get();
  if (!snap.exists) return res.status(404).json({ error: 'Аккаунт не найден.' });
  const account = snap.data();
  if (account.role !== 'admin') return res.status(403).json({ error: 'Сбросить можно только пароль администратора.' });
  const temporaryPassword = crypto.randomBytes(12).toString('base64url') + 'A9!';
  const salt = crypto.randomBytes(16).toString('hex');
  await ref.update({
    salt: salt, passwordHash: hashPassword(temporaryPassword, salt).toString('hex'),
    updatedAt: admin.firestore.FieldValue.serverTimestamp()
  });
  res.json({ ok: true, temporaryPassword: temporaryPassword });
}));

// Serve only the public website files; backend source and configuration stay private.
app.get('/', (_req, res) => res.sendFile(path.join(ROOT, 'index.html')));
app.get('/index.html', (_req, res) => res.sendFile(path.join(ROOT, 'index.html')));
app.get('/mobile.css', (_req, res) => res.sendFile(path.join(ROOT, 'mobile.css')));
app.get('/games.html', (_req, res) => {
  res.sendFile(path.join(ROOT, 'games.html'), error => {
    if (error && !res.headersSent) {
      const status = error.statusCode === 404 ? 404 : 500;
      res.status(status).json({
        error: status === 404 ? 'Раздел игр пока не подключён.' : 'Не удалось открыть раздел.'
      });
    }
  });
});

app.use((req, res) => res.status(404).json({ error: 'Маршрут не найден.' }));
app.use((error, _req, res, _next) => {
  const code = error && error.code || '';
  const status = code === 'FIREBASE_NOT_CONFIGURED' || code === 'SESSION_SECRET_NOT_CONFIGURED' ? 503 : 500;
  console.error('[black-seduction-error]', code, error && error.message || error);
  res.status(status).json({
    error: status === 503 ? 'Сервер ещё не настроен: проверь переменные окружения Render.' : 'Внутренняя ошибка сервера.'
  });
});

async function verifyFirebaseConnection() {
  if (!firebaseConfigured()) {
    console.warn('[black-seduction-firebase-check] Firebase Admin credentials are not configured.');
    return;
  }
  try {
    const { auth, db } = getFirebase();
    const ownerUid = safeText(process.env.OWNER_FIREBASE_UID, 128);
    if (ownerUid) await auth.getUser(ownerUid);
    const settings = await db.collection('system').doc('settings').get();
    console.log('[black-seduction-firebase-check] Firebase Auth and Firestore reachable; project=' +
      PROJECT_ID + '; ownerUidVerified=' + Boolean(ownerUid) +
      '; settingsDocumentExists=' + settings.exists);
  } catch (error) {
    const code = safeText(error && (error.code || error.name) || 'unknown', 80);
    console.error('[black-seduction-firebase-check] Connection failed; code=' + code);
  }
}

app.listen(PORT, '0.0.0.0', () => {
  console.log('[black-seduction] listening on 0.0.0.0:' + PORT + '; Firebase Admin configured: ' + firebaseConfigured());
  void verifyFirebaseConnection();
});
