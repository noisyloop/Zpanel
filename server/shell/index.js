const { spawn } = require('child_process');
const { appendFileSync, mkdirSync } = require('fs');
const path = require('path');

// ── Command whitelist ────────────────────────────────────────────────────────
//
// Each command lists the exact argument TEMPLATES (call shapes) it may be run
// with. A call must match one template position by position, with the same
// length. A template entry is a literal string or a token (RegExp/function).
//
// The previous design accepted any argument that matched ANY pattern of the
// command, in any order and any number — e.g. `chmod 4777 /bin/bash` or
// `crontab /tmp/evil` were valid because each word individually was. Only
// shapes the panel actually uses are listed here; anything else is refused.

// Absolute path: safe charset, no dot-dot segments, never looks like a flag.
const ABS = arg => /^\/[a-zA-Z0-9/_.@+-]*$/.test(arg) && !arg.split('/').includes('..');
const NAME     = /^[a-zA-Z0-9_@+][a-zA-Z0-9_.@+-]{0,254}$/;  // single path component
const SYSUSER  = /^[a-zA-Z0-9_][a-zA-Z0-9_-]{0,31}$/;
const OWNER    = /^[a-zA-Z0-9_][a-zA-Z0-9_-]{0,31}:[a-zA-Z0-9_][a-zA-Z0-9_-]{0,31}$/;
const PM2NAME  = /^[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}$/;
const DIGITS   = /^\d{1,12}$/;
const DOMAIN   = /^(\*\.)?([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/;
const GIT_REF  = arg => /^[a-zA-Z0-9_][a-zA-Z0-9_./-]{0,99}$/.test(arg) && !arg.includes('..');
const HTTPS_URL = /^https:\/\/[a-zA-Z0-9.-]+\/[a-zA-Z0-9._/%-]*$/;
const SELECTOR = /^[a-zA-Z0-9_][a-zA-Z0-9_-]{0,62}$/;

const COMMAND_WHITELIST = {
  // System stats (read-only)
  df:       { bin: 'df',       templates: [[], ['-h'], ['-k'], ['-h', ABS], ['-k', ABS]] },
  free:     { bin: 'free',     templates: [[], ['-m'], ['-b']] },
  uptime:   { bin: 'uptime',   templates: [[]] },
  hostname: { bin: 'hostname', templates: [[]] },
  uname:    { bin: 'uname',    templates: [[], ['-a'], ['-r'], ['-m'], ['-s']] },

  // Nginx / SSL
  nginx:     { bin: 'nginx',     templates: [['-t'], ['-s', 'reload']] },
  systemctl: { bin: 'systemctl', templates: [['reload', 'nginx'], ['restart', 'nginx'], ['status', 'nginx'],
                                             ['reload', 'bind9'], ['reload', 'named']] },
  certbot:   { bin: 'certbot',   templates: [
    ['--nginx', '-d', DOMAIN, '--non-interactive', '--agree-tos',
      /^--email=[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/, '--redirect'],
    ['renew', '--non-interactive'],
  ] },

  // Email
  postmap:  { bin: 'postmap',  templates: [[arg => /^hash:\//.test(arg) && ABS(arg.slice(5))]] },
  doveadm:  { bin: 'doveadm',  templates: [['reload']] },
  'opendkim-genkey': { bin: 'opendkim-genkey', templates: [['-s', SELECTOR, '-d', DOMAIN, '-r', '-b', '2048']] },

  // Isolation
  useradd:  { bin: 'useradd',  templates: [['-m', '-d', ABS, '-s', '/usr/sbin/nologin', SYSUSER]] },
  userdel:  { bin: 'userdel',  templates: [[SYSUSER], ['-r', SYSUSER]] },
  setquota: { bin: 'setquota', templates: [['-u', SYSUSER, DIGITS, DIGITS, '0', '0', ABS]] },
  repquota: { bin: 'repquota', templates: [['-u', ABS]] },
  chown:    { bin: 'chown',    templates: [['-R', OWNER, ABS]] },
  chmod:    { bin: 'chmod',    templates: [['-R', '755', ABS]] },

  // App installer / deploy
  wget:     { bin: 'wget',     templates: [['-q', '-O', ABS, HTTPS_URL]] },
  tar:      { bin: 'tar',      templates: [
    ['-czf', ABS, '-C', ABS, NAME],                                  // backup
    ['-xzf', ABS, '--strip-components=1', '-C', ABS],                // installer
    ['-xzf', ABS, '-C', ABS, '--no-same-owner', '--no-overwrite-dir'], // restore
  ] },
  unzip:    { bin: 'unzip',    templates: [['-q', '-o', ABS, '-d', ABS]] },
  npm:      { bin: 'npm',      templates: [
    ['install', '--prefix', ABS, '--omit=dev'],
    ['install', '--prefix', ABS, 'ghost-cli', '--production'],
  ] },
  composer: { bin: 'composer', templates: [['install', '--no-dev', '--optimize-autoloader', '--working-dir', ABS]] },
  pm2:      { bin: 'pm2',      templates: [
    ['jlist'], ['save'], ['kill'],
    ['start', PM2NAME], ['stop', PM2NAME], ['restart', PM2NAME], ['delete', PM2NAME],
    ['logs', PM2NAME, '--lines', /^\d{1,5}$/],
    ['start', ABS, '--name', PM2NAME, '--cwd', ABS],
  ] },
  git:      { bin: 'git',      templates: [
    ['-C', ABS, 'pull', 'origin', GIT_REF],
    ['-C', ABS, 'rev-parse', 'HEAD'],
  ] },

  // Backups
  mysqldump: { bin: 'mysqldump', templates: [[
    /^--host=[a-zA-Z0-9._-]+$/, /^--port=\d{1,5}$/, /^--user=[a-zA-Z0-9_-]+$/,
    '--no-tablespaces', '--single-transaction', '--quick', '--routines',
    '--result-file', ABS, /^[a-zA-Z0-9_]{1,64}$/,
  ]] },
};

function tokenMatches(token, arg) {
  if (typeof token === 'string')   return token === arg;
  if (token instanceof RegExp)     return token.test(arg);
  if (typeof token === 'function') return token(arg) === true;
  return false;
}

function templateMatches(template, args) {
  return template.length === args.length && template.every((t, i) => tokenMatches(t, args[i]));
}

const LOG_DIR = path.join(__dirname, '../logs');
mkdirSync(LOG_DIR, { recursive: true });
const AUDIT_LOG = path.join(LOG_DIR, 'shell-audit.log');

function auditLog(entry) {
  const line = JSON.stringify({ ...entry, ts: new Date().toISOString() }) + '\n';
  try { appendFileSync(AUDIT_LOG, line); } catch { /* non-fatal */ }
}

function validateArgs(command, args) {
  if (!Object.prototype.hasOwnProperty.call(COMMAND_WHITELIST, command)) {
    throw new Error(`Command not whitelisted: ${command}`);
  }
  const entry = COMMAND_WHITELIST[command];
  if (!Array.isArray(args) || !args.every(a => typeof a === 'string' && !a.includes('\0'))) {
    throw new Error(`Argument not allowed for ${command}: arguments must be strings`);
  }
  if (!entry.templates.some(t => templateMatches(t, args))) {
    throw new Error(`Argument not allowed for ${command}: ${JSON.stringify(args)} matches no permitted form`);
  }
  return entry.bin;
}

/**
 * Run a whitelisted command with explicit arg array.
 * Returns a Promise that resolves to { stdout, stderr, code }.
 * Also emits events if caller needs streaming (see runStreaming).
 */
// Spawn options derived from the caller's context.
//   context.runAs = { uid, gid, home } — drop privileges to that Linux account
//   context.env   = { NAME: value }    — extra env vars (e.g. MYSQL_PWD), never logged
function spawnOptions(context) {
  const opts = { shell: false };
  if (context.env || context.runAs) {
    opts.env = { ...process.env, ...(context.env || {}) };
  }
  if (context.runAs) {
    const { uid, gid, home } = context.runAs;
    if (!Number.isInteger(uid) || !Number.isInteger(gid) || uid === 0) {
      throw new Error('runAs requires a non-root numeric uid/gid');
    }
    opts.uid = uid;
    opts.gid = gid;
    if (home) { opts.env.HOME = home; opts.cwd = home; }
  }
  return opts;
}

function run(command, args = [], context = {}) {
  const bin  = validateArgs(command, args);
  const opts = spawnOptions(context);

  auditLog({ command, args, user: context.user || 'system', ip: context.ip || null, uid: opts.uid ?? null });

  return new Promise((resolve, reject) => {
    const proc = spawn(bin, args, opts);
    let stdout = '';
    let stderr = '';

    proc.stdout.on('data', d => { stdout += d.toString(); });
    proc.stderr.on('data', d => { stderr += d.toString(); });

    proc.on('error', err => {
      auditLog({ command, args, error: err.message, user: context.user || 'system' });
      reject(err);
    });

    proc.on('close', code => {
      auditLog({ command, args, code, user: context.user || 'system' });
      resolve({ stdout, stderr, code });
    });
  });
}

/**
 * Streaming variant — returns the ChildProcess so the caller can
 * pipe stdout/stderr to a WebSocket or SSE stream.
 */
function runStreaming(command, args = [], context = {}) {
  const bin  = validateArgs(command, args);
  const opts = spawnOptions(context);
  auditLog({ command, args, streaming: true, user: context.user || 'system', ip: context.ip || null });
  return spawn(bin, args, opts);
}

module.exports = { run, runStreaming, validateArgs, COMMAND_WHITELIST };
