# Черный Соблазн — backend

Node.js/Express backend for the existing v25 website, with Firebase Admin SDK integration.

## Render service
- Runtime: Node
- Build command: npm install
- Start command: npm start
- Health check: /healthz
- Region: Frankfurt
- Plan: Free

## Required environment variables
Add these only in Render Dashboard → service → Environment. Never commit secrets.

- NODE_ENV=production
- FIREBASE_PROJECT_ID=herni-6aef0
- FIREBASE_SERVICE_ACCOUNT_JSON — complete service-account JSON from Firebase Console → Project settings → Service accounts.
- SESSION_SECRET — random secret, at least 32 characters.
- OWNER_BOOTSTRAP_SECRET — separate random one-time secret, at least 24 characters.
- OWNER_FIREBASE_UID=xZ34i7ADMYa9VCViMJZssk10Zut1

## API
- GET /healthz — Render health check.
- GET /api/status — backend status, no secret values.
- POST /api/auth/bootstrap-owner — one-time owner initialization. Header: x-owner-bootstrap-secret. JSON: { tag, password, name }. Password minimum: 10 characters.
- POST /api/auth/login — tag/password login, rate limited. Sets an HttpOnly session cookie.
- GET /api/auth/me — current session.
- POST /api/auth/logout — clears session.
- GET /api/owner/accounts — owner-only account list.
- POST /api/owner/admins — owner-only admin creation.
- PATCH /api/owner/accounts/:uid/status — owner-only status changes.

Passwords are hashed server-side with scrypt. Account records are stored in Firestore collection accounts. Firestore client access should remain denied; all data access must go through the Node backend.

## Firestore rules
firestore.rules denies browser reads/writes. Publish it to project herni-6aef0 after verifying the selected Firebase project. Firebase Admin SDK requests from Render bypass Firestore client rules.

## Integration status
This commit adds the Node runtime and server-side authentication API foundation. Existing v25 UI still needs migration from browser localStorage to shared Firestore APIs; chats, reviews, complaints, tasks, norms and attachments are not yet synchronized across browsers. Do not treat the current site UI as fully multi-user until that migration and access-control tests are complete.
