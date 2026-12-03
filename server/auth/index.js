const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const db = require('../db');
require('dotenv').config();

const SALT_ROUNDS = 12;
const JWT_SECRET = process.env.JWT_SECRET;
const JWT_REFRESH_SECRET = process.env.JWT_REFRESH_SECRET;
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || '15m';
const JWT_REFRESH_EXPIRES_IN = process.env.JWT_REFRESH_EXPIRES_IN || '7d';

if (!JWT_SECRET || !JWT_REFRESH_SECRET) {
  throw new Error('JWT_SECRET and JWT_REFRESH_SECRET must be set in environment');
}
if (process.env.NODE_ENV === 'production' &&
    [JWT_SECRET, JWT_REFRESH_SECRET].some(s => s.length < 32 || s.startsWith('change-this'))) {
  throw new Error('JWT secrets must be long random values in production (not the .env.example placeholders)');
}

// ── User management ──────────────────────────────────────────────────────────

function createUser(username, plainPassword, role = 'user') {
  const password = bcrypt.hashSync(plainPassword, SALT_ROUNDS);
  const stmt = db.prepare(
    'INSERT INTO users (username, password, role) VALUES (?, ?, ?)'
  );
  return stmt.run(username, password, role);
}

function findUser(username) {
  return db.prepare('SELECT * FROM users WHERE username = ?').get(username);
}

function verifyPassword(plainPassword, hash) {
  return bcrypt.compareSync(plainPassword, hash);
}

// ── Token helpers ─────────────────────────────────────────────────────────────

function issueAccessToken(user) {
  return jwt.sign(
    { sub: user.id, username: user.username, role: user.role },
    JWT_SECRET,
    { expiresIn: JWT_EXPIRES_IN }
  );
}

function issueRefreshToken(userId) {
  const token = crypto.randomBytes(40).toString('hex');
  const expiresAt = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString();
  db.prepare(
    'INSERT INTO refresh_tokens (user_id, token, expires_at) VALUES (?, ?, ?)'
  ).run(userId, token, expiresAt);
  return token;
}

function consumeRefreshToken(token) {
  const row = db.prepare(
    'SELECT * FROM refresh_tokens WHERE token = ? AND expires_at > datetime(\'now\')'
  ).get(token);
  if (!row) return null;
  db.prepare('DELETE FROM refresh_tokens WHERE id = ?').run(row.id);
  return row;
}

function revokeAllRefreshTokens(userId) {
  db.prepare('DELETE FROM refresh_tokens WHERE user_id = ?').run(userId);
}

function verifyAccessToken(token) {
  return jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });
}

/**
 * Verify an access token AND re-load the user, so a deleted account stops
 * working immediately and a demoted admin loses admin rights immediately
 * (the role inside the token is never trusted on its own).
 */
function userFromAccessToken(token) {
  const claims = verifyAccessToken(token);
  const user = db.prepare('SELECT id, username, role FROM users WHERE id = ?').get(claims.sub);
  if (!user) throw new Error('User no longer exists');
  return { ...claims, sub: user.id, username: user.username, role: user.role };
}

// ── WebSocket tickets ─────────────────────────────────────────────────────────
// Browsers cannot set an Authorization header on a WebSocket, so the access
// token used to travel in the URL (?token=…) — where it lands in proxy and
// access logs and stays valid for 15 minutes. Instead the client asks for a
// ticket over an authenticated request: single-use, valid for 30 seconds,
// bound to one WebSocket path.

const WS_TICKET_TTL_MS = 30 * 1000;
const wsTickets = new Map(); // ticket -> { userId, path, expires }

function issueWsTicket(userId, wsPath) {
  const now = Date.now();
  for (const [t, v] of wsTickets) if (v.expires < now) wsTickets.delete(t);
  const ticket = crypto.randomBytes(24).toString('hex');
  wsTickets.set(ticket, { userId, path: wsPath, expires: now + WS_TICKET_TTL_MS });
  return ticket;
}

/** Consume a ticket; returns the current user (DB-fresh) or throws. */
function consumeWsTicket(ticket, wsPath) {
  const entry = typeof ticket === 'string' ? wsTickets.get(ticket) : undefined;
  if (entry) wsTickets.delete(ticket); // single use, even on mismatch
  if (!entry || entry.expires < Date.now() || entry.path !== wsPath) throw new Error('Invalid ticket');
  const user = db.prepare('SELECT id, username, role FROM users WHERE id = ?').get(entry.userId);
  if (!user) throw new Error('User no longer exists');
  return { sub: user.id, username: user.username, role: user.role };
}

// ── Middleware ────────────────────────────────────────────────────────────────

function requireAuth(req, res, next) {
  const header = req.headers['authorization'];
  if (!header || !header.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Missing token' });
  }
  const token = header.slice(7);

  // API key path: tokens starting with "zpk_" are long-lived machine tokens
  if (token.startsWith('zpk_')) {
    const apiKeys = require('./apiKeys');
    const user    = apiKeys.verifyApiKey(token);
    if (!user) return res.status(401).json({ error: 'Invalid API key' });
    req.user = { sub: user.id, username: user.username, role: user.role, via: 'api_key' };
    return next();
  }

  // JWT path
  try {
    req.user = userFromAccessToken(token);
    next();
  } catch {
    return res.status(401).json({ error: 'Invalid or expired token' });
  }
}

function requireAdmin(req, res, next) {
  requireAuth(req, res, () => {
    if (req.user.role !== 'admin') {
      return res.status(403).json({ error: 'Admin only' });
    }
    next();
  });
}

// ── Audit helper ──────────────────────────────────────────────────────────────

function audit(req, action, target, args, result) {
  const userId = req.user?.sub ?? null;
  const username = req.user?.username ?? 'anonymous';
  const ip = req.ip;
  db.prepare(
    'INSERT INTO audit_log (user_id, username, action, target, args, ip, result) VALUES (?,?,?,?,?,?,?)'
  ).run(userId, username, action, target ?? null, args ? JSON.stringify(args) : null, ip, result ?? null);
}

module.exports = {
  createUser, findUser, verifyPassword,
  issueAccessToken, issueRefreshToken, consumeRefreshToken,
  revokeAllRefreshTokens, verifyAccessToken, userFromAccessToken,
  issueWsTicket, consumeWsTicket,
  requireAuth, requireAdmin, audit,
};
