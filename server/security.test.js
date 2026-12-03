// Regression tests for the security review fixes. Each block names the
// finding it guards against; see SECURITY-REVIEW.md.

const os   = require('os');
const path = require('path');
const fs   = require('fs');
const crypto = require('crypto');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'zpanel-sec-'));
const www = path.join(tmp, 'www');
const outside = path.join(tmp, 'outside');
fs.mkdirSync(path.join(www, 'mallory'), { recursive: true });
fs.mkdirSync(path.join(www, 'alice'),   { recursive: true });
fs.mkdirSync(outside, { recursive: true });
fs.writeFileSync(path.join(outside, 'secret.txt'), 'SECRET');
fs.symlinkSync(outside, path.join(www, 'mallory', 'link'));

process.env.FILE_ROOT  = www;
process.env.VHOST_ROOT = www;
process.env.VSFTPD_CHROOT_BASE = www;
process.env.ZONE_DIR   = path.join(tmp, 'zones');
process.env.DB_PATH    = path.join(tmp, 'z.db');
process.env.JWT_SECRET = 'test-secret';
process.env.JWT_REFRESH_SECRET = 'test-refresh-secret';

const db    = require('./db');
const files = require('./modules/files');
const paths = require('./lib/paths');

afterAll(() => fs.rmSync(tmp, { recursive: true, force: true }));

const mallory = { sub: 1001, username: 'mallory', role: 'user' };
const admin   = { sub: 1000, username: 'admin',   role: 'admin' };

describe('file manager: tenant scoping + symlinks (C3)', () => {
  const root = files.rootFor(mallory);

  test('a user root is FILE_ROOT/<username>', () => {
    expect(root).toBe(path.join(www, 'mallory'));
  });

  test("cannot list another tenant's directory", () => {
    expect(() => files.listDir('../alice', root)).toThrow(/outside allowed root/);
  });

  test('cannot read through a symlink that leaves the root', () => {
    expect(() => files.readStream('/link/secret.txt', root)).toThrow(/outside allowed root/);
  });

  test('cannot upload through a symlinked directory', () => {
    const tmpFile = path.join(tmp, 'upload.tmp');
    fs.writeFileSync(tmpFile, 'x');
    expect(() => files.saveUpload(tmpFile, '/link', 'evil', root)).toThrow(/outside allowed root/);
    expect(fs.existsSync(path.join(outside, 'evil'))).toBe(false);
  });

  test('deleting a symlink removes the link, not its target', () => {
    fs.symlinkSync(outside, path.join(root, 'link2'));
    files.remove('/link2', root);
    expect(fs.existsSync(path.join(outside, 'secret.txt'))).toBe(true);
  });

  test('cannot delete the root itself', () => {
    expect(() => files.remove('/', root)).toThrow();
  });

  test('admins get the whole FILE_ROOT', () => {
    expect(files.rootFor(admin)).toBe(path.resolve(www));
  });
});

describe('nginx vhost: doc_root injection + scoping (C7)', () => {
  const vhost = require('./modules/domains/vhost');

  test('rejects newline / directive injection in doc_root', () => {
    const evil = `${www}/mallory/x;\n    location /leak { alias /; autoindex on; }\n    #`;
    expect(() => vhost.safeDocRoot(evil, path.join(www, 'mallory'))).toThrow();
  });

  test("rejects another tenant's directory and the base itself", () => {
    const mine = path.join(www, 'mallory');
    expect(() => vhost.safeDocRoot(path.join(www, 'alice', 'site'), mine)).toThrow();
    expect(() => vhost.safeDocRoot(www, mine)).toThrow();
    expect(vhost.safeDocRoot(path.join(mine, 'site'), mine)).toBe(path.join(mine, 'site'));
  });

  test('buildVhostConfig refuses unsafe values even if called directly', () => {
    expect(() => vhost.buildVhostConfig('x.test', '/var/www/a; include /etc/passwd')).toThrow();
  });
});

describe('DNS: record IDOR + zone injection (H9, H10)', () => {
  const dns = require('./modules/dns');
  let d1, d2;
  beforeAll(() => {
    db.prepare("INSERT INTO users (id, username, password) VALUES (2001, 'dnsa', 'x'), (2002, 'dnsb', 'x')").run();
    d1 = db.prepare("INSERT INTO domains (user_id, domain, doc_root) VALUES (2001, 'a.test', '/x')").run().lastInsertRowid;
    d2 = db.prepare("INSERT INTO domains (user_id, domain, doc_root) VALUES (2002, 'b.test', '/x')").run().lastInsertRowid;
  });

  test("cannot update or delete another domain's record via own domain id", () => {
    const victim = dns.addRecord(d1, 'A', '@', '1.2.3.4');
    expect(() => dns.updateRecord(d2, victim.id, { value: '6.6.6.6' })).toThrow('Record not found');
    expect(() => dns.deleteRecord(d2, victim.id)).toThrow('Record not found');
    expect(dns.listRecords(d1).find(r => r.id === victim.id).value).toBe('1.2.3.4');
  });

  test('rejects zone-file injection via TXT, SRV, TTL and priority', () => {
    expect(() => dns.addRecord(d2, 'TXT', 'x', 'a"\n$INCLUDE /etc/shadow\n; "')).toThrow();
    expect(() => dns.addRecord(d2, 'SRV', '_sip', '5 5060 x\n$INCLUDE /etc/shadow')).toThrow();
    expect(() => dns.addRecord(d2, 'A', 'x', '1.2.3.4', '3600\n$INCLUDE /etc/shadow')).toThrow();
    expect(() => dns.addRecord(d2, 'MX', '@', 'mx.b.test', 3600, '10\n@ IN A 6.6.6.6')).toThrow();
  });

  test('still accepts ordinary records', () => {
    expect(() => dns.addRecord(d2, 'TXT', '@', 'v=spf1 mx ~all')).not.toThrow();
    expect(() => dns.addRecord(d2, 'SRV', '_sip', '5 5060 sip.b.test', 3600, 10)).not.toThrow();
  });
});

describe('cron: system user is resolved server-side (C2)', () => {
  const cron = require('./modules/cron');
  beforeAll(() => {
    db.prepare("INSERT INTO users (id, username, password) VALUES (3001, 'cronu', 'x'), (3002, 'cronv', 'x')").run();
    db.prepare("INSERT INTO system_users (user_id, system_user, home_dir) VALUES (3001, 'zp_cronu', '/h/u'), (3002, 'zp_cronv', '/h/v')").run();
  });
  const u = { sub: 3001, role: 'user' };

  test('user gets their own system user', () => {
    expect(cron.resolveSystemUser(u, undefined)).toBe('zp_cronu');
    expect(cron.resolveSystemUser(u, 'zp_cronu')).toBe('zp_cronu');
  });

  test('user cannot target other accounts', () => {
    for (const target of ['zp_cronv', 'www-data', 'mysql', 'root']) {
      expect(() => cron.resolveSystemUser(u, target)).toThrow();
    }
  });

  test('admin cannot target un-provisioned accounts either', () => {
    expect(() => cron.resolveSystemUser({ sub: 1, role: 'admin' }, 'root')).toThrow();
    expect(cron.resolveSystemUser({ sub: 1, role: 'admin' }, 'zp_cronv')).toBe('zp_cronv');
  });

  test('% (crontab stdin/newline) and newlines in the schedule are rejected', () => {
    expect(() => cron.validateCommand('/bin/cat%secret')).toThrow('disallowed');
    expect(cron.validateExpression('*\t*  * * *')).toBe('* * * * *');
  });
});

describe('deploy: webhook verification never throws (H8) + build presets (C1)', () => {
  const deploy = require('./modules/deploy');
  const secret = 'a'.repeat(64);

  test('malformed signatures and non-buffer bodies fail closed instead of throwing', () => {
    expect(deploy.verifySignature(Buffer.from('{}'), secret, 'sha256=00')).toBe(false);
    expect(deploy.verifySignature({ parsed: 'object' }, secret, 'sha256=' + '0'.repeat(64))).toBe(false);
    expect(deploy.verifySignature(Buffer.from('{}'), secret, 'short')).toBe(false);
  });

  test('a valid GitHub signature still verifies', () => {
    const body = Buffer.from('{"ref":"refs/heads/main"}');
    const sig = 'sha256=' + crypto.createHmac('sha256', secret).update(body).digest('hex');
    expect(deploy.verifySignature(body, secret, sig)).toBe(true);
  });

  test('only npm / composer presets are accepted as build commands', () => {
    expect(deploy.normaliseBuildCmd('npm install --prefix /var/www/x')).toBe('npm');
    expect(deploy.normaliseBuildCmd('composer install')).toBe('composer');
    for (const bad of ['chmod 4777 /bin/bash', 'crontab /tmp/x', 'userdel -r alice', 'mysql -e x']) {
      expect(() => deploy.validateHookParams({ deployDir: '/var/www/x', buildCmd: bad })).toThrow('Invalid build_cmd');
    }
  });

  test("deploy_dir must be inside the owner's web root", () => {
    db.prepare("INSERT INTO users (id, username, password) VALUES (4001, 'mallory', 'x')").run();
    expect(() => deploy.createHook(4001, { name: 'h', deployDir: '/etc' })).toThrow();
    expect(() => deploy.createHook(4001, { name: 'h', deployDir: path.join(www, 'alice') })).toThrow();
    expect(() => deploy.createHook(4001, { name: 'h', deployDir: path.join(www, 'mallory', 'link') })).toThrow();
    const ok = deploy.createHook(4001, { name: 'h', deployDir: path.join(www, 'mallory', 'app'), buildCmd: 'npm' });
    expect(ok.build_cmd).toBe('npm');
  });
});

describe('apps: wp-config injection + install dir (C6, H13)', () => {
  const apps = require('./modules/apps');

  test('PHP string values are escaped', () => {
    expect(apps.phpString("x'); system($_GET[c]); //")).toBe("x\\'); system($_GET[c]); //");
    expect(apps.phpString('a\\')).toBe('a\\\\');
  });

  test('siteUrl must be a plain http(s) URL', () => {
    expect(() => apps.validateSiteUrl("https://x.test/'.system('id').'")).toThrow();
    expect(() => apps.validateSiteUrl('javascript:alert(1)')).toThrow();
    expect(apps.validateSiteUrl('https://x.test/')).toBe('https://x.test');
  });

  test('install dir cannot be the web root or another tenant', () => {
    const mine = path.join(www, 'mallory');
    expect(() => apps.safeInstallDir(www, mine)).toThrow();
    expect(() => apps.safeInstallDir(mine, mine)).toThrow();
    expect(() => apps.safeInstallDir(path.join(www, 'alice', 'wp'), mine)).toThrow();
  });
});

describe('databases: reserved names (C5)', () => {
  const dbs = require('./modules/databases');
  test.each([['mysql', 'u1'], ['MySQL', 'u1'], ['mine', 'root'], ['sys', 'u2']])(
    'refuses %s / %s before touching MySQL', async (name, user) => {
      await expect(dbs.createDatabase(1, name, user, 'password123')).rejects.toThrow('reserved');
    });
});

describe('email: address validation (H11)', () => {
  const email = require('./modules/email');
  test('rejects maildir traversal local parts', () => {
    expect(() => email.validateAddress('..@a.test')).toThrow();
    expect(() => email.validateAddress('.x@a.test')).toThrow();
    expect(email.validateAddress('Bob.Smith@a.test')).toBe('bob.smith@a.test');
  });
  test('quota must be a plain integer', () => {
    expect(() => email.validateQuota('500\nevil')).toThrow();
    expect(email.validateQuota(500)).toBe(500);
  });
});

describe('ftp: chroot scoping (H13)', () => {
  const ftp = require('./modules/ftp');
  const mine = path.join(www, 'mallory');
  test('chroot must be inside the tenant tree and config-safe', () => {
    expect(() => ftp.safeChrootDir(www, mine)).toThrow();
    expect(() => ftp.safeChrootDir(path.join(www, 'alice'), mine)).toThrow();
    expect(() => ftp.safeChrootDir(`${mine}/x\nlocal_root=/`, mine)).toThrow();
    expect(ftp.safeChrootDir(path.join(mine, 'ftp'), mine)).toBe(path.join(mine, 'ftp'));
  });
});

describe('paths helper', () => {
  test('stripSymlinks removes nested links only', () => {
    const d = path.join(tmp, 'strip');
    fs.mkdirSync(path.join(d, 'sub'), { recursive: true });
    fs.writeFileSync(path.join(d, 'sub', 'f'), 'x');
    fs.symlinkSync('/etc', path.join(d, 'sub', 'l'));
    expect(paths.stripSymlinks(d)).toBe(1);
    expect(fs.existsSync(path.join(d, 'sub', 'f'))).toBe(true);
  });
});

describe('users: an account with audit history can be deleted', () => {
  const users = require('./modules/users');
  const auth  = require('./auth');
  test('delete succeeds, audit rows survive, API keys are gone', () => {
    const u = users.createUser('leaver', 'password123');
    auth.audit({ user: { sub: u.id, username: 'leaver' }, ip: '127.0.0.1' }, 'login', 'leaver', null, 'ok');
    require('./auth/apiKeys').generateKey(u.id, 'k');
    expect(() => users.deleteUser(u.id, 1)).not.toThrow();
    expect(db.prepare("SELECT COUNT(*) n FROM audit_log WHERE username = 'leaver'").get().n).toBe(1);
    expect(db.prepare('SELECT COUNT(*) n FROM api_keys WHERE user_id = ?').get(u.id).n).toBe(0);
  });
});

describe('WebSocket tickets (no tokens in URLs)', () => {
  const auth = require('./auth');
  let uid;
  beforeAll(() => { uid = require('./modules/users').createUser('wsuser', 'password123').id; });

  test('a ticket works once, for its own path only', () => {
    const t = auth.issueWsTicket(uid, '/ws/stats');
    expect(auth.consumeWsTicket(t, '/ws/stats').username).toBe('wsuser');
    expect(() => auth.consumeWsTicket(t, '/ws/stats')).toThrow('Invalid ticket');
    const t2 = auth.issueWsTicket(uid, '/ws/stats');
    expect(() => auth.consumeWsTicket(t2, '/ws/logs')).toThrow('Invalid ticket');
    expect(() => auth.consumeWsTicket(t2, '/ws/stats')).toThrow('Invalid ticket'); // burned by the mismatch
  });

  test('tickets expire after 30 seconds', () => {
    const t = auth.issueWsTicket(uid, '/ws/logs');
    const now = Date.now();
    const spy = jest.spyOn(Date, 'now').mockReturnValue(now + 31_000);
    try { expect(() => auth.consumeWsTicket(t, '/ws/logs')).toThrow('Invalid ticket'); }
    finally { spy.mockRestore(); }
  });

  test('a JWT is not accepted as a ticket', () => {
    expect(() => auth.consumeWsTicket(auth.issueAccessToken({ id: uid, username: 'wsuser', role: 'user' }), '/ws/stats')).toThrow();
  });
});
