/**
 * Tear down everything a panel user was granted on the host.
 *
 * Without this, deleting a panel user only removed the DB row: their sites
 * kept being served, FTP logins and mailboxes kept working, cron jobs and
 * PM2 apps kept running, and their MySQL account kept its password.
 *
 * Two levels:
 *   - default  — revoke ACCESS: vhosts, DNS zones, FTP logins, cron jobs,
 *                PM2 processes, mail routing, MySQL logins, Linux login.
 *                Data (web files, maildirs, databases, backups, home dir) is
 *                kept on disk for the administrator.
 *   - purge    — additionally DELETE that data.
 *
 * Every step is best-effort and reported, so one missing service (e.g. no
 * MySQL in dev) never blocks revoking the rest.
 */

const fs   = require('fs');
const path = require('path');
const db   = require('../../db');
const shell = require('../../shell');
const { tenantRoot, assertWithin } = require('../../lib/paths');

const VHOST_ROOT = process.env.VHOST_ROOT || '/var/www';

async function step(report, label, fn) {
  try {
    const detail = await fn();
    report.push({ step: label, ok: true, ...(detail ? { detail } : {}) });
  } catch (err) {
    report.push({ step: label, ok: false, error: err.message });
  }
}

async function deprovisionUser(userId, { purge = false, context = {} } = {}) {
  const user = db.prepare('SELECT id, username, role FROM users WHERE id = ?').get(userId);
  if (!user) throw new Error('User not found');
  const report = [];

  const domains = db.prepare('SELECT * FROM domains WHERE user_id = ?').all(userId);
  const sysUser = db.prepare('SELECT * FROM system_users WHERE user_id = ?').get(userId);

  // 1. Stop PM2 apps (in the tenant's daemon, or root's for legacy rows)
  const procs = require('../processes');
  for (const app of db.prepare(
    "SELECT * FROM installed_apps WHERE user_id = ? AND pm2_name IS NOT NULL AND status != 'removed'"
  ).all(userId)) {
    await step(report, `pm2 delete ${app.pm2_name}`, async () => {
      const ctx = procs.contextForUser(userId, context);
      await shell.run('pm2', ['delete', app.pm2_name], ctx);
      await shell.run('pm2', ['save'], ctx);
    });
  }
  if (sysUser) {
    await step(report, 'stop tenant PM2 daemon', async () => {
      await shell.run('pm2', ['kill'], procs.contextForUser(userId, context));
    });
  }

  // 2. Cron jobs: delete rows, then rewrite each affected crontab
  const cron = require('../cron');
  const cronUsers = db.prepare('SELECT DISTINCT system_user FROM cron_jobs WHERE user_id = ?').all(userId);
  db.prepare('DELETE FROM cron_jobs WHERE user_id = ?').run(userId);
  for (const { system_user } of cronUsers) {
    await step(report, `clear cron for ${system_user}`, () => cron.syncCrontab(system_user));
  }

  // 3. Web serving + DNS
  const vhost = require('../domains/vhost');
  const dns   = require('../dns');
  for (const d of domains) {
    await step(report, `remove vhost ${d.domain}`, () => vhost.removeVhost(d.domain, context));
    await step(report, `remove zone ${d.domain}`, () => dns.removeZoneFile(d.domain));
  }

  // 4. FTP logins
  const ftp = require('../ftp');
  for (const a of db.prepare('SELECT id, ftp_user FROM ftp_accounts WHERE user_id = ?').all(userId)) {
    await step(report, `remove ftp ${a.ftp_user}`, () => ftp.deleteAccount(a.id));
  }

  // 5. Mail: drop mailboxes and aliases on this user's domains, rebuild maps
  const email = require('../email');
  const boxes = db.prepare('SELECT * FROM mailboxes WHERE user_id = ?').all(userId);
  db.prepare('DELETE FROM mailboxes WHERE user_id = ?').run(userId);
  for (const d of domains) db.prepare('DELETE FROM email_aliases WHERE domain_id = ?').run(d.id);
  await step(report, 'rebuild postfix maps', () => email.rebuildPostfixMaps(context));
  await step(report, 'rebuild dovecot users', () => email.rebuildDovecotPasswd(context));
  if (purge) {
    for (const b of boxes) {
      await step(report, `delete maildir ${b.address}`, () => email.removeMaildir(b.address));
    }
  }

  // 6. MySQL: always revoke the login; drop the data only on purge
  const dbs = require('../databases');
  for (const row of db.prepare('SELECT * FROM databases WHERE user_id = ?').all(userId)) {
    if (purge) {
      await step(report, `drop database ${row.db_name}`, () => dbs.dropDatabase(row.id));
    } else {
      await step(report, `drop mysql user ${row.db_user}`, () => dbs.dropDbUser(row.db_user));
    }
  }

  // 7. Installed-app records; on purge remove their files too
  for (const app of db.prepare("SELECT * FROM installed_apps WHERE user_id = ? AND status != 'removed'").all(userId)) {
    if (purge) {
      await step(report, `delete app files ${app.install_dir}`, () => {
        require('../apps').safeInstallDir(app.install_dir);
        fs.rmSync(app.install_dir, { recursive: true, force: true });
      });
    }
  }

  // 8. Backups (purge only — otherwise the archives stay in BACKUP_DIR)
  if (purge) {
    const backups = require('../backups');
    for (const b of db.prepare('SELECT * FROM backups WHERE user_id = ?').all(userId)) {
      await step(report, `delete backup ${path.basename(b.path)}`, () => {
        backups.safeBackupPath(b.path);
        fs.rmSync(b.path, { force: true });
      });
    }
  }

  // 9. Web files (purge only). Never for admins: their tree is all of VHOST_ROOT.
  if (purge && user.role !== 'admin') {
    await step(report, 'delete web files', () => {
      const root = tenantRoot(VHOST_ROOT, user);
      assertWithin(VHOST_ROOT, root, { allowRoot: false });
      fs.rmSync(root, { recursive: true, force: true });
      return root;
    });
  }

  // 10. Linux account: always removed (login revoked); -r also deletes home on purge
  if (sysUser) {
    await step(report, `userdel ${sysUser.system_user}`, async () => {
      const r = await shell.run('userdel', purge ? ['-r', sysUser.system_user] : [sysUser.system_user], context);
      if (r.code !== 0 && !/does not exist/.test(r.stderr)) throw new Error(r.stderr.trim());
    });
    db.prepare('DELETE FROM system_users WHERE id = ?').run(sysUser.id);
  }

  return report;
}

module.exports = { deprovisionUser };
