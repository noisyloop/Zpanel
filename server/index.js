require('dotenv').config();
const express    = require('express');
const http       = require('http');
const path       = require('path');
const helmet     = require('helmet');
const cookieParser = require('cookie-parser');
const WebSocket  = require('ws');
const { consumeWsTicket } = require('./auth');
const { getSnapshot }       = require('./modules/stats');

// ── Express setup ─────────────────────────────────────────────────────────────

const app = express();

// Security headers (defense-in-depth). The CSP is conservative — the SPA only
// loads its own scripts/styles and connects back to its own origin (incl. ws).
// Inline styles are allowed because the SPA uses some style="..." attributes;
// inline scripts are NOT allowed, which neutralises any innerHTML-based XSS.
app.use(helmet({
  contentSecurityPolicy: {
    useDefaults: true,
    directives: {
      'default-src':   ["'self'"],
      'script-src':    ["'self'"],
      'style-src':     ["'self'", "'unsafe-inline'"],
      'img-src':       ["'self'", 'data:'],
      'connect-src':   ["'self'", 'ws:', 'wss:'],
      'frame-ancestors': ["'none'"],
      'object-src':    ["'none'"],
      'base-uri':      ["'self'"],
    },
  },
  crossOriginEmbedderPolicy: false, // would block the QR data: img otherwise
}));

// Deploy webhooks need the exact raw bytes for HMAC verification, so capture
// them before the JSON parser consumes the stream (json() skips bodies that
// have already been read).
app.use('/api/deploy/webhook', express.raw({ type: '*/*', limit: '1mb' }));

// Body parsers with explicit, conservative limits. Multer handles uploads
// separately, so 1 MB is plenty for JSON / form bodies.
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: false, limit: '1mb' }));
app.use(cookieParser());

// Serve frontend static files
app.use(express.static(path.join(__dirname, '../client')));

// ── API routes ────────────────────────────────────────────────────────────────

app.use('/api/auth',   require('./auth/routes'));
app.use('/api/stats',  require('./modules/stats/routes'));
app.use('/api/files',  require('./modules/files/routes'));
app.use('/api/domains', require('./modules/domains/routes'));
app.use('/api/domains/:domainId/dns', require('./modules/dns/routes'));
app.use('/api/domains/:domainId/ssl', require('./modules/ssl/routes'));
app.use('/api/ssl',       require('./modules/ssl/routes'));
app.use('/api/email',     require('./modules/email/routes'));
app.use('/api/databases', require('./modules/databases/routes'));
app.use('/api/ftp',       require('./modules/ftp/routes'));
app.use('/api/cron',      require('./modules/cron/routes'));
app.use('/api/apps',      require('./modules/apps/routes'));
app.use('/api/processes', require('./modules/processes/routes'));
app.use('/api/isolation', require('./modules/isolation/routes'));
app.use('/api/deploy',    require('./modules/deploy/routes'));
app.use('/api/users',         require('./modules/users/routes'));
app.use('/api/audit',         require('./modules/audit/routes'));
app.use('/api/backups',       require('./modules/backups/routes'));
app.use('/api/notifications', require('./modules/notifications/routes'));

// SPA fallback — serve index.html for all non-API routes
app.get('*', (req, res) => {
  if (req.path.startsWith('/api/')) {
    return res.status(404).json({ error: 'Not found' });
  }
  res.sendFile(path.join(__dirname, '../client/index.html'));
});

// Last-resort error handler: never leak stack traces to clients.
// eslint-disable-next-line no-unused-vars
app.use((err, req, res, next) => {
  const status = err.status || err.statusCode || 500;
  if (status >= 500) console.error('[zpanel] request error:', err);
  if (!res.headersSent) res.status(status).json({ error: status >= 500 ? 'Internal error' : err.message });
});

// Safety net: an async route that throws must not take the whole panel down
// (Express 4 does not catch rejected promises from handlers).
process.on('unhandledRejection', err => {
  console.error('[zpanel] unhandled rejection:', err);
});

// ── HTTP + WebSocket server ───────────────────────────────────────────────────

const server  = http.createServer(app);
// Two path-bound WebSocket.Servers on one HTTP server abort each other's
// handshakes (the non-matching one answers 400), so route upgrades by hand.
const wss     = new WebSocket.Server({ noServer: true });
const wssLogs = new WebSocket.Server({ noServer: true });
server.on('upgrade', (req, socket, head) => {
  let pathname;
  try { pathname = new URL(req.url, 'http://localhost').pathname; } catch { pathname = ''; }
  const target = pathname === '/ws/stats' ? wss : pathname === '/ws/logs' ? wssLogs : null;
  if (!target) { socket.destroy(); return; }
  target.handleUpgrade(req, socket, head, ws => target.emit('connection', ws, req));
});

wss.on('connection', (ws, req) => {
  // Expect a one-time ticket from POST /api/auth/ws-ticket: /ws/stats?ticket=<t>
  const url    = new URL(req.url, 'http://localhost');
  try {
    consumeWsTicket(url.searchParams.get('ticket'), '/ws/stats');
  } catch {
    ws.close(4001, 'Unauthorized');
    return;
  }

  const interval = setInterval(() => {
    if (ws.readyState !== WebSocket.OPEN) return clearInterval(interval);
    try {
      ws.send(JSON.stringify(getSnapshot()));
    } catch {
      clearInterval(interval);
    }
  }, 2000);

  ws.on('close', () => clearInterval(interval));
});

// ── PM2 log streaming WebSocket: /ws/logs?ticket=<t>&name=<pm2name> ──────────
const pm2Procs = require('./modules/processes');

wssLogs.on('connection', (ws, req) => {
  const url  = new URL(req.url, 'http://localhost');
  const name  = url.searchParams.get('name');

  let user;
  try { user = consumeWsTicket(url.searchParams.get('ticket'), '/ws/logs'); } catch {
    ws.close(4001, 'Unauthorized'); return;
  }
  if (!name) { ws.close(4002, 'name required'); return; }
  // Only the process owner (or an admin) may tail its logs
  if (!pm2Procs.canControl(user, name)) { ws.close(4003, 'Forbidden'); return; }

  let proc;
  try {
    proc = pm2Procs.tailLogs(name, 50, pm2Procs.contextForName(name, { user: user.username }));
  } catch (err) {
    ws.send(JSON.stringify({ error: err.message }));
    ws.close(); return;
  }

  const send = chunk => {
    if (ws.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify({ line: chunk.toString() }));
    }
  };

  proc.stdout.on('data', send);
  proc.stderr.on('data', send);
  proc.on('close', () => { if (ws.readyState === WebSocket.OPEN) ws.close(); });
  ws.on('close', () => { try { proc.kill(); } catch { /* already gone */ } });
});

// ── Seed default admin if no users exist ──────────────────────────────────────

(function seedAdmin() {
  const db   = require('./db');
  const auth = require('./auth');
  const count = db.prepare('SELECT COUNT(*) as n FROM users').get().n;
  if (count === 0) {
    // No more well-known default: use ADMIN_PASSWORD, or generate a random one
    // and print it exactly once.
    const generated = !process.env.ADMIN_PASSWORD;
    const password  = process.env.ADMIN_PASSWORD || require('crypto').randomBytes(12).toString('base64url');
    auth.createUser('admin', password, 'admin');
    console.log('[zpanel] Default admin created. Username: admin');
    if (generated) {
      console.warn(`[zpanel] Generated admin password (shown once, change it after login): ${password}`);
    }
  }
})();

// ── SSL renewal scheduler ─────────────────────────────────────────────────────

require('./modules/ssl').startRenewalScheduler(30);

// ── Start ─────────────────────────────────────────────────────────────────────

const PORT = parseInt(process.env.PORT || '3000', 10);
server.listen(PORT, () => {
  console.log(`[zpanel] Listening on http://localhost:${PORT}`);
});

module.exports = { app, server };
