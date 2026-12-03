const shell = require('./index');

describe('shell whitelist', () => {
  test('rejects unlisted command', () => {
    expect(() => shell.run('rm', ['-rf', '/'])).toThrow('not whitelisted');
  });

  test('rejects disallowed arg for whitelisted command', () => {
    expect(() => shell.run('df', ['--output=source,avail'])).toThrow('Argument not allowed');
  });

  test('accepts valid df command', async () => {
    const result = await shell.run('df', ['-k', '/']);
    expect(result.code).toBe(0);
    expect(result.stdout).toMatch(/\//);
  });

  test('accepts uptime with no args', async () => {
    const result = await shell.run('uptime', []);
    expect(result.code).toBe(0);
  });
});

describe('shell whitelist — positional templates', () => {
  const ok  = (cmd, args) => expect(() => shell.validateArgs(cmd, args)).not.toThrow();
  const bad = (cmd, args) => expect(() => shell.validateArgs(cmd, args)).toThrow(/not allowed|not whitelisted/);

  test('every call shape the panel uses is accepted', () => {
    ok('tar', ['-czf', '/var/backups/zpanel/files-1.tar.gz', '-C', '/var/www', 'alice']);
    ok('tar', ['-xzf', '/tmp/wp.tar.gz', '--strip-components=1', '-C', '/var/www/alice/blog']);
    ok('tar', ['-xzf', '/var/backups/zpanel/b.tar.gz', '-C', '/var/www/alice', '--no-same-owner', '--no-overwrite-dir']);
    ok('mysqldump', ['--host=127.0.0.1', '--port=3306', '--user=root', '--no-tablespaces',
      '--single-transaction', '--quick', '--routines', '--result-file', '/var/backups/x.sql', 'shop_db']);
    ok('useradd', ['-m', '-d', '/home/zp_alice', '-s', '/usr/sbin/nologin', 'zp_alice']);
    ok('setquota', ['-u', 'zp_alice', '2097152', '2097152', '0', '0', '/']);
    ok('chown', ['-R', 'zp_alice:zp_alice', '/home/zp_alice']);
    ok('chown', ['-R', 'www-data:www-data', '/var/www/alice/blog']);
    ok('chmod', ['-R', '755', '/var/www/alice/blog']);
    ok('userdel', ['zp_alice']);
    ok('userdel', ['-r', 'zp_alice']);
    ok('repquota', ['-u', '/']);
    ok('pm2', ['jlist']); ok('pm2', ['save']); ok('pm2', ['kill']);
    ok('pm2', ['restart', 'ghost-abc123']);
    ok('pm2', ['logs', 'ghost-abc123', '--lines', '50']);
    ok('pm2', ['start', '/var/www/alice/ghost/node_modules/.bin/ghost', '--name', 'ghost-1', '--cwd', '/var/www/alice/ghost']);
    ok('git', ['-C', '/var/www/alice/app', 'pull', 'origin', 'feature/x-1']);
    ok('git', ['-C', '/var/www/alice/app', 'rev-parse', 'HEAD']);
    ok('npm', ['install', '--prefix', '/var/www/alice/app', '--omit=dev']);
    ok('npm', ['install', '--prefix', '/var/www/alice/ghost', 'ghost-cli', '--production']);
    ok('composer', ['install', '--no-dev', '--optimize-autoloader', '--working-dir', '/var/www/alice/app']);
    ok('wget', ['-q', '-O', '/tmp/wp.tar.gz', 'https://wordpress.org/latest.tar.gz']);
    ok('unzip', ['-q', '-o', '/var/www/alice/site.zip', '-d', '/var/www/alice/site']);
    ok('nginx', ['-t']); ok('systemctl', ['reload', 'nginx']);
    ok('certbot', ['--nginx', '-d', 'example.com', '--non-interactive', '--agree-tos', '--email=a@example.com', '--redirect']);
    ok('certbot', ['renew', '--non-interactive']);
    ok('postmap', ['hash:/etc/postfix/virtual_mailbox_maps']);
    ok('doveadm', ['reload']);
    ok('opendkim-genkey', ['-s', 'mail', '-d', 'example.com', '-r', '-b', '2048']);
  });

  test('words that were individually allowed can no longer be recombined', () => {
    bad('chmod', ['4777', '/bin/bash']);              // old: each word matched some pattern
    bad('chmod', ['-R', '4777', '/bin/bash']);
    bad('chown', ['-R', 'root:root']);                 // wrong arity
    bad('tar', ['-cf', '/etc/cron.d/x', '/tmp/payload']);
    bad('tar', ['-xzf', '/tmp/a.tgz', '-C', '/']);     // missing safety flags
    bad('pm2', ['start', '../evil.js']);
    bad('pm2', ['start', '/tmp/evil.js']);             // path start needs --name/--cwd form
    bad('npm', ['install', 'evil-pkg']);
    bad('git', ['-C', '/var/www/a', 'checkout', 'origin']);
    bad('userdel', ['-r', '-r']);
    bad('useradd', ['-m', 'mallory', '-s', '/bin/bash', '-d', '/root']);
    bad('certbot', ['renew', '-d', 'example.com', '--non-interactive']);
  });

  test('flags, dot-dot paths and non-strings are refused in value positions', () => {
    bad('git', ['-C', '/var/www/a', 'pull', 'origin', '--upload-pack=touch /x']);
    bad('git', ['-C', '/var/www/a', 'pull', 'origin', '-c']);
    bad('git', ['-C', '/var/www/a/../../../etc', 'rev-parse', 'HEAD']);
    bad('pm2', ['delete', '-s']);
    bad('userdel', ['-f']);
    bad('postmap', ['hash:/etc/postfix/../shadow']);
    bad('setquota', ['-u', 'zp_alice', 2048, 2048, '0', '0', '/']);
    bad('crontab', ['/tmp/x']);                        // no longer whitelisted at all
    bad('mysql', ['-e', 'DROP DATABASE x']);
    bad('toString', []);                               // prototype keys are not commands
  });
});
