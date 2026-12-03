const os   = require('os');
const path = require('path');
const fs   = require('fs');

// Point every system path at a temp dir — nothing here may touch /etc.
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'zpanel-deprov-'));
Object.assign(process.env, {
  DB_PATH: path.join(tmp, 'z.db'),
  JWT_SECRET: 'x', JWT_REFRESH_SECRET: 'y',
  VHOST_ROOT: path.join(tmp, 'www'), FILE_ROOT: path.join(tmp, 'www'),
  VSFTPD_CHROOT_BASE: path.join(tmp, 'www'),
  NGINX_AVAILABLE: path.join(tmp, 'na'), NGINX_ENABLED: path.join(tmp, 'ne'),
  ZONE_DIR: path.join(tmp, 'zones'),
  VSFTPD_USER_DIR: path.join(tmp, 'vsftpd'), VSFTPD_PASSWD_FILE: path.join(tmp, 'vsftpd.passwd'),
  POSTFIX_DIR: path.join(tmp, 'postfix'), VIRTUAL_MAILBOX_BASE: path.join(tmp, 'mail'),
  DOVECOT_USERS_FILE: path.join(tmp, 'dovecot-users'),
  BACKUP_DIR: path.join(tmp, 'backups'),
});
['na', 'ne', 'zones'].forEach(d => fs.mkdirSync(path.join(tmp, d), { recursive: true }));

const db    = require('../../db');
const users = require('./index');
const ftp   = require('../ftp');
const dns   = require('../dns');
const { deprovisionUser } = require('./deprovision');

afterAll(() => fs.rmSync(tmp, { recursive: true, force: true }));

async function seed(username) {
  const u = users.createUser(username, 'password123');
  const web = path.join(tmp, 'www', username);
  fs.mkdirSync(path.join(web, 'site'), { recursive: true });
  fs.writeFileSync(path.join(web, 'site', 'index.html'), 'hi');
  const dom = `${username}.test`;
  const d = db.prepare('INSERT INTO domains (user_id, domain, doc_root) VALUES (?, ?, ?)')
    .run(u.id, dom, path.join(web, 'site')).lastInsertRowid;
  fs.writeFileSync(path.join(tmp, 'na', `${dom}.conf`), '# vhost');
  dns.writeZoneFile(dom, username, []);
  await ftp.createAccount(u.id, `${username}ftp`, 'password123', path.join(web, 'ftp'), web);
  db.prepare("INSERT INTO mailboxes (user_id, domain_id, address, password) VALUES (?, ?, ?, 'x')").run(u.id, d, `a@${dom}`);
  fs.mkdirSync(path.join(tmp, 'mail', dom, 'a', 'new'), { recursive: true });
  db.prepare("INSERT INTO cron_jobs (user_id, system_user, expression, command) VALUES (?, 'zp_x', '* * * * *', '/bin/true')").run(u.id);
  return { u, web, dom };
}

test('default: revokes access, keeps data', async () => {
  const { u, web, dom } = await seed('keeper');
  const report = await deprovisionUser(u.id);
  expect(Array.isArray(report)).toBe(true);

  expect(fs.existsSync(path.join(tmp, 'na', `${dom}.conf`))).toBe(false);     // vhost gone
  expect(fs.existsSync(path.join(tmp, 'zones', `db.${dom}`))).toBe(false);    // zone gone
  expect(fs.existsSync(path.join(tmp, 'vsftpd', 'keeperftp'))).toBe(false);   // ftp login gone
  expect(fs.readFileSync(path.join(tmp, 'vsftpd.passwd'), 'utf8')).not.toContain('keeperftp');
  expect(db.prepare('SELECT COUNT(*) n FROM mailboxes WHERE user_id = ?').get(u.id).n).toBe(0);
  expect(fs.readFileSync(path.join(tmp, 'postfix', 'virtual_mailbox_maps'), 'utf8')).not.toContain(dom);
  expect(db.prepare('SELECT COUNT(*) n FROM cron_jobs WHERE user_id = ?').get(u.id).n).toBe(0);

  expect(fs.existsSync(path.join(web, 'site', 'index.html'))).toBe(true);     // data kept
  expect(fs.existsSync(path.join(tmp, 'mail', dom, 'a'))).toBe(true);
});

test('purge: also deletes web files and maildirs', async () => {
  const { u, web, dom } = await seed('purged');
  await deprovisionUser(u.id, { purge: true });
  expect(fs.existsSync(web)).toBe(false);
  expect(fs.existsSync(path.join(tmp, 'mail', dom, 'a'))).toBe(false);
  // other tenants untouched
  expect(fs.existsSync(path.join(tmp, 'www', 'keeper', 'site', 'index.html'))).toBe(true);
});

test('purge never deletes the web root for an admin', async () => {
  const a = users.createUser('boss', 'password123', 'admin');
  await deprovisionUser(a.id, { purge: true });
  expect(fs.existsSync(path.join(tmp, 'www', 'keeper'))).toBe(true);
});
