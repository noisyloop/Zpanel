const fs     = require('fs');
const path   = require('path');
const crypto = require('crypto');
const shell  = require('../../shell');
const db     = require('../../db');
const dbs    = require('../databases');
const { assertWithin, assertConfigSafe, stripSymlinks } = require('../../lib/paths');

// Latest WordPress download URL (stable)
const WP_URL = 'https://wordpress.org/latest.tar.gz';

// ── Path safety ───────────────────────────────────────────────────────────────

const INSTALL_BASE = process.env.VHOST_ROOT || '/var/www';

// `root` narrows the base to the caller's tree (INSTALL_BASE/<username>).
// The install dir may never be the base itself: uninstall deletes it.
function safeInstallDir(dir, root = INSTALL_BASE) {
  if (typeof dir !== 'string') throw new Error('Invalid install_dir');
  const resolved = path.resolve(dir);
  try {
    assertConfigSafe(resolved, 'install_dir');
    return assertWithin(root, resolved, { allowRoot: false });
  } catch {
    throw Object.assign(new Error('install_dir outside allowed base'), { code: 'FORBIDDEN' });
  }
}

// Escape a value for a single-quoted PHP string literal.
function phpString(v) {
  return String(v).replace(/\\/g, '\\\\').replace(/'/g, "\\'");
}

function validateSiteUrl(siteUrl) {
  let u;
  try { u = new URL(siteUrl); } catch { throw new Error('siteUrl must be a valid http(s) URL'); }
  if (!['http:', 'https:'].includes(u.protocol) || !/^[a-zA-Z0-9:/._~%-]+$/.test(siteUrl)) {
    throw new Error('siteUrl must be a valid http(s) URL');
  }
  return siteUrl.replace(/\/+$/, '');
}

// ── Progress emitter helper ───────────────────────────────────────────────────
// Callers pass an `onLog` callback to receive step-by-step progress strings.

function log(onLog, msg) { if (onLog) onLog(msg); }

// ── WordPress installer ───────────────────────────────────────────────────────

async function installWordPress({ userId, domainId, installDir, dbName, dbUser, dbPassword, siteUrl, adminEmail, root }, context = {}, onLog) {
  const absDir = safeInstallDir(installDir, root);
  siteUrl = validateSiteUrl(siteUrl);
  fs.mkdirSync(absDir, { recursive: true });

  log(onLog, 'Creating database…');
  await dbs.createDatabase(userId, dbName, dbUser, dbPassword);

  log(onLog, 'Downloading WordPress…');
  const archive = `/tmp/wp-${crypto.randomBytes(4).toString('hex')}.tar.gz`;
  const dl = await shell.run('wget', ['-q', '-O', archive, WP_URL], context);
  if (dl.code !== 0) throw new Error(`Download failed: ${dl.stderr}`);

  log(onLog, 'Extracting…');
  const ex = await shell.run('tar', ['-xzf', archive, '--strip-components=1', '-C', absDir], context);
  if (ex.code !== 0) throw new Error(`Extraction failed: ${ex.stderr}`);
  try { fs.unlinkSync(archive); } catch { /* temp file */ }
  stripSymlinks(absDir);

  log(onLog, 'Writing wp-config.php…');
  writeWpConfig(absDir, dbName, dbUser, dbPassword, siteUrl);

  log(onLog, 'Setting permissions…');
  await shell.run('chmod', ['-R', '755', absDir], context);
  await shell.run('chown', ['-R', `www-data:www-data`, absDir], context);

  const row = db.prepare(
    `INSERT INTO installed_apps (user_id, domain_id, app_type, app_version, install_dir, db_name, db_user, status)
     VALUES (?, ?, 'wordpress', 'latest', ?, ?, ?, 'active')`
  ).run(userId, domainId || null, absDir, dbName, dbUser);

  log(onLog, `Done. Visit ${siteUrl}/wp-admin to complete setup.`);
  return db.prepare('SELECT * FROM installed_apps WHERE id = ?').get(row.lastInsertRowid);
}

function writeWpConfig(dir, dbName, dbUser, dbPass, siteUrl) {
  // Generate unique keys/salts
  const salt = () => crypto.randomBytes(32).toString('base64').slice(0, 64);
  const content = `<?php
define('DB_NAME',     '${phpString(dbName)}');
define('DB_USER',     '${phpString(dbUser)}');
define('DB_PASSWORD', '${phpString(dbPass)}');
define('DB_HOST',     'localhost');
define('DB_CHARSET',  'utf8mb4');
define('DB_COLLATE',  '');

define('AUTH_KEY',         '${salt()}');
define('SECURE_AUTH_KEY',  '${salt()}');
define('LOGGED_IN_KEY',    '${salt()}');
define('NONCE_KEY',        '${salt()}');
define('AUTH_SALT',        '${salt()}');
define('SECURE_AUTH_SALT', '${salt()}');
define('LOGGED_IN_SALT',   '${salt()}');
define('NONCE_SALT',       '${salt()}');

$table_prefix = 'wp_';
define('WP_DEBUG', false);
define('WP_SITEURL', '${phpString(siteUrl)}');
define('WP_HOME',    '${phpString(siteUrl)}');

if (!defined('ABSPATH')) define('ABSPATH', __DIR__ . '/');
require_once ABSPATH . 'wp-settings.php';
`;
  fs.writeFileSync(path.join(dir, 'wp-config.php'), content, { mode: 0o640 });
}

// ── Ghost installer ───────────────────────────────────────────────────────────

async function installGhost({ userId, domainId, installDir, siteUrl, pm2Name, root }, context = {}, onLog) {
  const absDir = safeInstallDir(installDir, root);
  siteUrl = validateSiteUrl(siteUrl);
  if (pm2Name !== undefined && pm2Name !== null && pm2Name !== '' && !/^[a-zA-Z0-9_.-]{1,64}$/.test(pm2Name)) {
    throw new Error('Invalid pm2Name');
  }
  if (pm2Name && db.prepare("SELECT id FROM installed_apps WHERE pm2_name = ? AND status != 'removed'").get(pm2Name)) {
    throw new Error(`PM2 name "${pm2Name}" is already in use`);
  }
  fs.mkdirSync(absDir, { recursive: true });

  // SECURITY: Ghost is installed and run as the tenant's own Linux user, in
  // that user's PM2 daemon — never as root. Admins without a system user
  // fall back to root's daemon (they are already root-equivalent).
  const owner = db.prepare('SELECT role FROM users WHERE id = ?').get(userId);
  const runAs = require('../isolation').runAsFor(userId);
  if (!runAs && owner?.role !== 'admin') {
    throw new Error('Provision a system user for this account before installing Ghost');
  }
  const userCtx = runAs ? { ...context, runAs } : context;
  if (runAs) {
    const own = await shell.run('chown', ['-R', `${runAs.systemUser}:${runAs.systemUser}`, absDir], context);
    if (own.code !== 0) throw new Error(`chown failed: ${own.stderr}`);
  }

  log(onLog, 'Installing Ghost via npm…');
  const install = await shell.run('npm', ['install', '--prefix', absDir, 'ghost-cli', '--production'], userCtx);
  if (install.code !== 0) throw new Error(`npm install failed: ${install.stderr}`);

  log(onLog, 'Writing Ghost config…');
  writeGhostConfig(absDir, siteUrl);
  if (runAs) await shell.run('chown', ['-R', `${runAs.systemUser}:${runAs.systemUser}`, absDir], context);

  const name = pm2Name || `ghost-${crypto.randomBytes(3).toString('hex')}`;

  log(onLog, `Starting with PM2 as "${name}"${runAs ? ` (user ${runAs.systemUser})` : ''}…`);
  const startArgs = ['start', path.join(absDir, 'node_modules/.bin/ghost'),
    '--name', name, '--cwd', absDir];
  const start = await shell.run('pm2', startArgs, userCtx);
  if (start.code !== 0) throw new Error(`PM2 start failed: ${start.stderr}`);

  await shell.run('pm2', ['save'], userCtx);

  const row = db.prepare(
    `INSERT INTO installed_apps (user_id, domain_id, app_type, app_version, install_dir, pm2_name, status)
     VALUES (?, ?, 'ghost', 'latest', ?, ?, 'active')`
  ).run(userId, domainId || null, absDir, name);

  log(onLog, `Ghost running as PM2 process "${name}".`);
  return db.prepare('SELECT * FROM installed_apps WHERE id = ?').get(row.lastInsertRowid);
}

function writeGhostConfig(dir, siteUrl) {
  const cfg = {
    url: siteUrl,
    server:   { port: 2368, host: '127.0.0.1' },
    database: { client: 'sqlite3', connection: { filename: path.join(dir, 'content/data/ghost.db') } },
    mail:     { transport: 'Direct' },
    logging:  { transports: ['file', 'stdout'] },
    process:  'local',
    paths:    { contentPath: path.join(dir, 'content') },
  };
  fs.mkdirSync(path.join(dir, 'content/data'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'config.production.json'), JSON.stringify(cfg, null, 2));
}

// ── Static site installer ─────────────────────────────────────────────────────

// archiveRoot: the directory the caller may read archives from (their file-manager root).
async function installStatic({ userId, domainId, installDir, archivePath, root, archiveRoot }, context = {}, onLog) {
  const absDir  = safeInstallDir(installDir, root);
  if (typeof archivePath !== 'string') throw new Error('Invalid archivePath');
  let absZip;
  try {
    absZip = assertWithin(archiveRoot || root || INSTALL_BASE, path.resolve(archivePath), { allowRoot: false });
    assertConfigSafe(absZip, 'archivePath');
  } catch {
    throw Object.assign(new Error('archivePath outside your files'), { code: 'FORBIDDEN' });
  }
  if (!fs.statSync(absZip).isFile()) throw new Error('archivePath is not a file');
  fs.mkdirSync(absDir, { recursive: true });

  log(onLog, 'Extracting archive…');
  const ex = await shell.run('unzip', ['-q', '-o', absZip, '-d', absDir], context);
  if (ex.code !== 0) throw new Error(`Unzip failed: ${ex.stderr}`);
  // Archives may contain symlinks pointing anywhere on the host — drop them.
  const dropped = stripSymlinks(absDir);
  if (dropped) log(onLog, `Removed ${dropped} symlink(s) from the archive.`);

  log(onLog, 'Setting permissions…');
  await shell.run('chmod', ['-R', '755', absDir], context);
  await shell.run('chown', ['-R', 'www-data:www-data', absDir], context);

  const row = db.prepare(
    `INSERT INTO installed_apps (user_id, domain_id, app_type, install_dir, status)
     VALUES (?, ?, 'static', ?, 'active')`
  ).run(userId, domainId || null, absDir);

  log(onLog, 'Static site deployed.');
  return db.prepare('SELECT * FROM installed_apps WHERE id = ?').get(row.lastInsertRowid);
}

// ── Uninstaller ───────────────────────────────────────────────────────────────

async function uninstall(id, context = {}, onLog) {
  const app = db.prepare('SELECT * FROM installed_apps WHERE id = ?').get(id);
  if (!app) throw new Error('App not found');

  log(onLog, `Uninstalling ${app.app_type} from ${app.install_dir}…`);

  // Stop PM2 process if present
  if (app.pm2_name) {
    try {
      const pctx = require('../processes').contextForUser(app.user_id, context);
      await shell.run('pm2', ['delete', app.pm2_name], pctx);
      await shell.run('pm2', ['save'], pctx);
      log(onLog, `Stopped PM2 process "${app.pm2_name}".`);
    } catch { /* process may already be gone */ }
  }

  // Drop database if WordPress
  if (app.db_name) {
    try {
      const dbRow = db.prepare('SELECT id FROM databases WHERE db_name = ?').get(app.db_name);
      if (dbRow) { await dbs.dropDatabase(dbRow.id); log(onLog, 'Database dropped.'); }
    } catch (err) { log(onLog, `DB drop warning: ${err.message}`); }
  }

  // Remove files — re-check the stored path so a bad row can never wipe the base
  try {
    safeInstallDir(app.install_dir);
    fs.rmSync(app.install_dir, { recursive: true, force: true });
    log(onLog, 'Files removed.');
  } catch (err) { log(onLog, `File removal warning: ${err.message}`); }

  db.prepare("UPDATE installed_apps SET status='removed' WHERE id=?").run(id);
  log(onLog, 'Done.');
  return app;
}

function listApps(userId) {
  return db.prepare('SELECT * FROM installed_apps WHERE user_id = ? ORDER BY created_at DESC').all(userId);
}

function listAllApps() {
  return db.prepare('SELECT * FROM installed_apps ORDER BY created_at DESC').all();
}

module.exports = {
  installWordPress, installGhost, installStatic, uninstall,
  listApps, listAllApps, safeInstallDir, phpString, validateSiteUrl,
};
