const shell = require('../../shell');

// ── PM2 JSON list ─────────────────────────────────────────────────────────────

async function list(context = {}) {
  const { stdout, code } = await shell.run('pm2', ['jlist'], context);
  if (code !== 0) return [];
  try {
    const raw = JSON.parse(stdout);
    return raw.map(proc => ({
      id:       proc.pm_id,
      name:     proc.name,
      status:   proc.pm2_env?.status ?? 'unknown',
      pid:      proc.pid,
      uptime:   proc.pm2_env?.pm_uptime ? Date.now() - proc.pm2_env.pm_uptime : null,
      restarts: proc.pm2_env?.restart_time ?? 0,
      cpu:      proc.monit?.cpu ?? 0,
      memMb:    proc.monit?.memory ? Math.round(proc.monit.memory / 1024 / 1024) : 0,
      cwd:      proc.pm2_env?.pm_cwd ?? null,
    }));
  } catch {
    return [];
  }
}

// ── Single process actions ────────────────────────────────────────────────────

// `nameOrId` is validated to be alphanumeric (safe for the whitelist)
function safeName(n) {
  if (!/^[a-zA-Z0-9_.-]{1,64}$/.test(String(n))) {
    throw new Error(`Invalid PM2 process name/id: ${n}`);
  }
  return String(n);
}

async function start(nameOrId, context = {}) {
  return shell.run('pm2', ['start', safeName(nameOrId)], context);
}

async function stop(nameOrId, context = {}) {
  return shell.run('pm2', ['stop', safeName(nameOrId)], context);
}

async function restart(nameOrId, context = {}) {
  return shell.run('pm2', ['restart', safeName(nameOrId)], context);
}

async function remove(nameOrId, context = {}) {
  const r = await shell.run('pm2', ['delete', safeName(nameOrId)], context);
  await shell.run('pm2', ['save'], context);
  return r;
}

async function save(context = {}) {
  return shell.run('pm2', ['save'], context);
}

// ── Log tail (streaming) ──────────────────────────────────────────────────────
// Returns a ChildProcess — caller pipes stdout to WebSocket.

function tailLogs(nameOrId, lines = 50, context = {}) {
  return shell.runStreaming('pm2', ['logs', safeName(nameOrId), '--lines', String(lines)], context);
}

// ── Per-tenant PM2 daemons ────────────────────────────────────────────────────
// Each tenant's processes live in a PM2 daemon running as that tenant's Linux
// user (PM2_HOME = ~/.pm2 of that user, selected via HOME by shell runAs), so
// a tenant app — and anything it is compromised into running — has only the
// tenant's privileges. Processes owned by a panel user without a provisioned
// system user (legacy rows, or admins) stay in root's daemon.

function ownerOfName(name) {
  const db = require('../../db');
  return db.prepare(
    "SELECT user_id FROM installed_apps WHERE pm2_name = ? AND status != 'removed' ORDER BY id DESC"
  ).get(String(name));
}

/** Shell context that targets the daemon holding process `name`. */
function contextForName(name, base = {}) {
  const owner = ownerOfName(name);
  if (!owner) return base;
  return contextForUser(owner.user_id, base);
}

/** Shell context for a panel user's own daemon (root daemon if none). */
function contextForUser(userId, base = {}) {
  const runAs = require('../isolation').runAsFor(userId);
  return runAs ? { ...base, runAs } : base;
}

/**
 * Processes visible to `user`: admins see every daemon (root + each tenant);
 * others see their own daemon plus any legacy processes of theirs in root's.
 */
async function listFor(user, base = {}) {
  const db = require('../../db');
  const out = [];
  const seen = new Set();
  const add = (procs, owner) => procs.forEach(p => {
    const key = `${owner}:${p.name}`;
    if (!seen.has(key)) { seen.add(key); out.push({ ...p, owner }); }
  });

  if (user.role === 'admin') {
    add(await list(base), 'root');
    for (const su of db.prepare('SELECT user_id, system_user FROM system_users').all()) {
      try { add(await list(contextForUser(su.user_id, base)), su.system_user); } catch { /* user gone */ }
    }
    return out;
  }
  const ctx = contextForUser(user.sub, base);
  if (ctx.runAs) add(await list(ctx), ctx.runAs.systemUser);
  const owned = ownedNames(user.sub);
  add((await list(base)).filter(p => owned.has(p.name)), 'root');
  return out;
}

// ── Ownership ─────────────────────────────────────────────────────────────────
// PM2 runs one shared daemon, so ownership is tracked in the panel DB: a
// process belongs to the user whose installed app registered its name.
// Admins may act on every process.

function ownedNames(userId) {
  const db = require('../../db');
  return new Set(
    db.prepare("SELECT pm2_name FROM installed_apps WHERE user_id = ? AND pm2_name IS NOT NULL AND status != 'removed'")
      .all(userId).map(r => r.pm2_name)
  );
}

function canControl(user, name) {
  if (user.role === 'admin') return true;
  return ownedNames(user.sub).has(String(name));
}

module.exports = {
  list, listFor, start, stop, restart, remove, save, tailLogs, safeName,
  ownedNames, canControl, contextForName, contextForUser,
};
