const express = require('express');
const { requireAuth, requireAdmin, audit } = require('../../auth');
const users = require('./index');
const auth  = require('../../auth');
const db    = require('../../db');
const rateLimit = require('express-rate-limit');

const passwordLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 10, standardHeaders: true, legacyHeaders: false });

const router = express.Router();

// GET /api/users — admin: list all users with resource counts
router.get('/', requireAdmin, (req, res) => {
  try {
    res.json(users.listUsers());
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// GET /api/users/:id — admin or self
router.get('/:id', requireAuth, (req, res) => {
  const id = parseInt(req.params.id, 10);
  if (req.user.role !== 'admin' && req.user.sub !== id) {
    return res.status(403).json({ error: 'Forbidden' });
  }
  const user = users.getUser(id);
  if (!user) return res.status(404).json({ error: 'User not found' });
  res.json(user);
});

// GET /api/users/:id/summary — admin or self
router.get('/:id/summary', requireAuth, (req, res) => {
  const id = parseInt(req.params.id, 10);
  if (req.user.role !== 'admin' && req.user.sub !== id) {
    return res.status(403).json({ error: 'Forbidden' });
  }
  try {
    res.json(users.getResourceSummary(id));
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// POST /api/users — admin: create a new panel user
router.post('/', requireAdmin, (req, res) => {
  const { username, password, role } = req.body;
  if (!username || !password) {
    return res.status(400).json({ error: 'username and password required' });
  }
  try {
    const user = users.createUser(username, password, role || 'user');
    audit(req, 'user_created', username, { role: user.role }, 'ok');
    res.status(201).json(user);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

// DELETE /api/users/:id[?purge=true] — admin: delete a user (cannot delete self).
// Always revokes everything the user was granted on the host (vhosts, DNS,
// FTP, cron, PM2, mail routing, MySQL logins, Linux login); ?purge=true also
// deletes their data. Returns a per-step report.
router.delete('/:id', requireAdmin, async (req, res) => {
  const id = parseInt(req.params.id, 10);
  const purge = req.query.purge === 'true';
  try {
    if (id === req.user.sub) throw new Error('Cannot delete your own account');
    const { deprovisionUser } = require('./deprovision');
    const report = await deprovisionUser(id, { purge, context: { user: req.user.username, ip: req.ip } });
    const user = users.deleteUser(id, req.user.sub);
    const failed = report.filter(r => !r.ok).length;
    audit(req, 'user_deleted', user.username, { purge, failedSteps: failed }, failed ? 'partial' : 'ok');
    res.json({ ok: true, purge, report });
  } catch (err) {
    const status = err.message === 'Cannot delete your own account' ? 400
                 : err.message === 'User not found' ? 404 : 500;
    res.status(status).json({ error: err.message });
  }
});

// PATCH /api/users/:id/password — admin or self: change password
router.patch('/:id/password', passwordLimiter, requireAuth, (req, res) => {
  const id = parseInt(req.params.id, 10);
  if (req.user.role !== 'admin' && req.user.sub !== id) {
    return res.status(403).json({ error: 'Forbidden' });
  }
  const { password, currentPassword } = req.body;
  if (typeof password !== 'string' || !password) return res.status(400).json({ error: 'password required' });
  // Changing your OWN password requires the current one, so a stolen
  // session token alone cannot take over the account.
  if (req.user.sub === id) {
    const row = db.prepare('SELECT password FROM users WHERE id = ?').get(id);
    if (typeof currentPassword !== 'string' || !row || !auth.verifyPassword(currentPassword, row.password)) {
      return res.status(401).json({ error: 'Current password is incorrect' });
    }
  }
  try {
    users.changePassword(id, password);
    // Log out every other session of that account
    auth.revokeAllRefreshTokens(id);
    audit(req, 'password_changed', String(id), null, 'ok');
    if (req.user.sub === id) {
      // Keep the current session alive with a fresh refresh token
      res.cookie('refresh_token', auth.issueRefreshToken(id), {
        httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: 'Strict',
        maxAge: 7 * 24 * 60 * 60 * 1000,
      });
    }
    res.json({ ok: true });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

// PATCH /api/users/:id/role — admin: change role (cannot change own role)
router.patch('/:id/role', requireAdmin, (req, res) => {
  const id = parseInt(req.params.id, 10);
  const { role } = req.body;
  if (!role) return res.status(400).json({ error: 'role required' });
  try {
    const user = users.changeRole(id, role, req.user.sub);
    auth.revokeAllRefreshTokens(id);
    audit(req, 'role_changed', user.username, { role }, 'ok');
    res.json(user);
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

module.exports = router;
