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
  const snapshot = await db.collection('accounts').orderBy('createdAt', 'desc').limit(250).get();
  const accounts = snapshot.docs.map(doc => {
    const x = doc.data();
    return {
      uid: doc.id, tag: x.tag, name: x.name || '', role: x.role,
      category: x.category || '', active: Boolean(x.active),
      banned: Boolean(x.banned), dismissed: Boolean(x.dismissed),
      normMessagesTarget: Number(x.normMessagesTarget || 300),
      normUsersTarget: Number(x.normUsersTarget || 5)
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
