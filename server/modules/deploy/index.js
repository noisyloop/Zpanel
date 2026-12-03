const crypto = require('crypto');
const path   = require('path');
const shell  = require('../../shell');
const db     = require('../../db');
const { assertWithin, tenantRoot } = require('../../lib/paths');

const DEPLOY_BASE = process.env.VHOST_ROOT || '/var/www';

// ── Hook CRUD ─────────────────────────────────────────────────────────────────

const DEPLOY_DIR_RE = /^\/[a-zA-Z0-9/_.-]{1,200}$/;
const BUILD_CMD_RE  = /^[a-zA-Z0-9 /._@%+:=\-]{1,256}$/;
const BRANCH_RE     = /^[a-zA-Z0-9/_.-]{1,100}$/;
const PM2_NAME_RE   = /^[a-zA-Z0-9_.-]{1,64}$/;

function validateHookParams({ deployDir, branch, buildCmd, pm2Name }) {
  if (typeof deployDir !== 'string' || !DEPLOY_DIR_RE.test(deployDir) || deployDir.split('/').includes('..')) {
    throw new Error('Invalid deploy_dir');
  }
  if (branch && (!BRANCH_RE.test(branch) || branch.startsWith('-') || branch.includes('..'))) {
    throw new Error('Invalid branch name');
  }
  if (buildCmd && (!BUILD_CMD_RE.test(buildCmd) || !normaliseBuildCmd(buildCmd))) throw new Error('Invalid build_cmd');
  if (pm2Name && !PM2_NAME_RE.test(pm2Name)) throw new Error('Invalid pm2_name');
}

// ── Build presets ─────────────────────────────────────────────────────────────
// SECURITY: build_cmd used to pick ANY whitelisted binary (chmod, crontab,
// useradd, ...) with free arguments, run as root. Now only two presets exist
// and their arguments are fixed by the server; the deploy dir is appended.
// Legacy values such as "npm install --prefix /x" map onto the preset.

const BUILD_PRESETS = {
  npm:      dir => ['npm', ['install', '--prefix', dir, '--omit=dev']],
  composer: dir => ['composer', ['install', '--no-dev', '--optimize-autoloader', '--working-dir', dir]],
};

function normaliseBuildCmd(buildCmd) {
  if (!buildCmd) return null;
  const first = String(buildCmd).trim().split(/\s+/)[0];
  return Object.prototype.hasOwnProperty.call(BUILD_PRESETS, first) ? first : null;
}

// ── Authorisation helpers ─────────────────────────────────────────────────────

function ownerOf(userId) {
  const u = db.prepare('SELECT id, username, role FROM users WHERE id = ?').get(userId);
  if (!u) throw new Error('Hook owner not found');
  return { sub: u.id, username: u.username, role: u.role };
}

// deploy_dir must be inside the owner's tree (VHOST_ROOT/<username>; admins:
// VHOST_ROOT), after resolving symlinks.
function assertDeployDir(owner, deployDir) {
  try {
    return assertWithin(tenantRoot(DEPLOY_BASE, owner), deployDir, { allowRoot: false });
  } catch {
    throw Object.assign(new Error('deploy_dir outside your web root'), { code: 'FORBIDDEN' });
  }
}

function assertPm2Owned(owner, pm2Name) {
  if (!pm2Name || owner.role === 'admin') return;
  const ok = db.prepare(
    "SELECT id FROM installed_apps WHERE user_id = ? AND pm2_name = ? AND status != 'removed'"
  ).get(owner.sub, pm2Name);
  if (!ok) throw Object.assign(new Error('pm2_name is not one of your processes'), { code: 'FORBIDDEN' });
}

function createHook(userId, { name, deployDir, branch = 'main', buildCmd = null, pm2Name = null }) {
  validateHookParams({ deployDir, branch, buildCmd, pm2Name });
  const owner = ownerOf(userId);
  assertDeployDir(owner, deployDir);
  assertPm2Owned(owner, pm2Name);
  buildCmd = normaliseBuildCmd(buildCmd);
  if (typeof name !== 'string' || !name.trim() || name.length > 100) throw new Error('Invalid name');
  const secret = crypto.randomBytes(32).toString('hex');
  const row = db.prepare(
    `INSERT INTO deploy_hooks (user_id, name, deploy_dir, branch, secret, build_cmd, pm2_name)
     VALUES (?, ?, ?, ?, ?, ?, ?)`
  ).run(userId, name, deployDir, branch, secret, buildCmd, pm2Name);
  return db.prepare('SELECT * FROM deploy_hooks WHERE id = ?').get(row.lastInsertRowid);
}

function updateHook(id, fields) {
  const hook = db.prepare('SELECT * FROM deploy_hooks WHERE id = ?').get(id);
  if (!hook) throw new Error('Hook not found');
  const params = {
    deployDir: fields.deployDir ?? hook.deploy_dir,
    branch:    fields.branch    ?? hook.branch,
    buildCmd:  fields.buildCmd  ?? hook.build_cmd,
    pm2Name:   fields.pm2Name   ?? hook.pm2_name,
  };
  validateHookParams(params);
  const owner = ownerOf(hook.user_id);
  assertDeployDir(owner, params.deployDir);
  assertPm2Owned(owner, params.pm2Name);
  params.buildCmd = normaliseBuildCmd(params.buildCmd);
  db.prepare(
    `UPDATE deploy_hooks SET name=?, deploy_dir=?, branch=?, build_cmd=?, pm2_name=? WHERE id=?`
  ).run(fields.name ?? hook.name, params.deployDir, params.branch,
        params.buildCmd, params.pm2Name, id);
  return db.prepare('SELECT * FROM deploy_hooks WHERE id = ?').get(id);
}

function deleteHook(id) {
  const hook = db.prepare('SELECT * FROM deploy_hooks WHERE id = ?').get(id);
  if (!hook) throw new Error('Hook not found');
  db.prepare('DELETE FROM deploy_hooks WHERE id = ?').run(id);
  return hook;
}

function getHook(id) {
  return db.prepare('SELECT * FROM deploy_hooks WHERE id = ?').get(id);
}

function listHooks(userId) {
  return db.prepare('SELECT * FROM deploy_hooks WHERE user_id = ? ORDER BY name').all(userId);
}

// ── HMAC verification ─────────────────────────────────────────────────────────

// Never throws: any malformed input simply fails verification. (A throw here
// used to crash the whole server via an unhandled promise rejection.)
function safeEqual(a, b) {
  const ba = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function verifySignature(rawBody, secret, signatureHeader) {
  // GitHub: X-Hub-Signature-256: sha256=<hex>
  // GitLab: X-Gitlab-Token: <secret>
  if (!signatureHeader || typeof signatureHeader !== 'string' || !secret) return false;

  try {
    if (signatureHeader.startsWith('sha256=')) {
      if (!Buffer.isBuffer(rawBody) && typeof rawBody !== 'string') return false;
      const expected = 'sha256=' + crypto
        .createHmac('sha256', secret)
        .update(rawBody)
        .digest('hex');
      return safeEqual(signatureHeader, expected);
    }
    // GitLab plain token
    return safeEqual(signatureHeader, secret);
  } catch {
    return false;
  }
}

// ── Deploy execution ──────────────────────────────────────────────────────────

async function runDeploy(hook, payload, context = {}) {
  const histRow = db.prepare(
    `INSERT INTO deploy_history (hook_id, commit_sha, commit_msg, triggered_by, status)
     VALUES (?, ?, ?, ?, 'running')`
  ).run(
    hook.id,
    payload.commitSha  || null,
    payload.commitMsg  || null,
    payload.pusher     || 'webhook',
  );
  const histId = histRow.lastInsertRowid;

  const lines = [];
  const log   = msg => lines.push(msg);

  try {
    // SECURITY: re-check the directory at deploy time (symlinks may have
    // changed) and run git + build as the owner's own Linux account, never
    // root, so repository hooks / git config / npm scripts can only do what
    // the tenant could already do.
    const owner = ownerOf(hook.user_id);
    assertDeployDir(owner, hook.deploy_dir);
    const runAs = require('../isolation').runAsFor(hook.user_id);
    if (!runAs && owner.role !== 'admin') {
      throw new Error('Provision a system user for this account before deploying');
    }
    const userCtx = runAs ? { ...context, runAs } : context;

    // git pull
    log(`[deploy] git pull in ${hook.deploy_dir}`);
    const pull = await shell.run('git', ['-C', hook.deploy_dir, 'pull', 'origin', hook.branch], userCtx);
    log(pull.stdout.trim() || pull.stderr.trim());
    if (pull.code !== 0) throw new Error(`git pull failed:\n${pull.stderr}`);

    // optional build step (npm install or composer install)
    const preset = normaliseBuildCmd(hook.build_cmd);
    if (hook.build_cmd && !preset) throw new Error(`Unsupported build_cmd: ${hook.build_cmd}`);
    if (preset) {
      const [cmd, args] = BUILD_PRESETS[preset](hook.deploy_dir);
      log(`[deploy] build: ${cmd} ${args.join(' ')}`);
      const build = await shell.run(cmd, args, userCtx);
      log(build.stdout.trim() || build.stderr.trim());
      if (build.code !== 0) throw new Error(`Build failed:\n${build.stderr}`);
    }

    // pm2 restart
    if (hook.pm2_name) {
      assertPm2Owned(owner, hook.pm2_name);
      log(`[deploy] pm2 restart ${hook.pm2_name}`);
      const pctx = require('../processes').contextForName(hook.pm2_name, context);
      await shell.run('pm2', ['restart', hook.pm2_name], pctx);
      await shell.run('pm2', ['save'], pctx);
    }

    // Get HEAD commit after pull
    const rev = await shell.run('git', ['-C', hook.deploy_dir, 'rev-parse', 'HEAD'], userCtx);
    const sha = rev.stdout.trim().slice(0, 8);
    log(`[deploy] Done. HEAD: ${sha}`);

    db.prepare(
      `UPDATE deploy_history SET status='success', output=?, finished_at=datetime('now') WHERE id=?`
    ).run(lines.join('\n'), histId);

    return { success: true, output: lines.join('\n'), histId };
  } catch (err) {
    log(`[deploy] ERROR: ${err.message}`);
    db.prepare(
      `UPDATE deploy_history SET status='failed', output=?, finished_at=datetime('now') WHERE id=?`
    ).run(lines.join('\n'), histId);
    return { success: false, output: lines.join('\n'), error: err.message, histId };
  }
}

function listHistory(hookId, limit = 20) {
  return db.prepare(
    'SELECT * FROM deploy_history WHERE hook_id = ? ORDER BY id DESC LIMIT ?'
  ).all(hookId, limit);
}

module.exports = {
  createHook, updateHook, deleteHook, getHook, listHooks,
  verifySignature, runDeploy, listHistory, validateHookParams, normaliseBuildCmd,
};
