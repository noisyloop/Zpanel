const os   = require('os');
const path = require('path');
const fs   = require('fs');
const safefs = require('./safefs');

let tmp, root, outside;
beforeEach(() => {
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'zpanel-safefs-'));
  root = path.join(tmp, 'www', 'mallory');
  outside = path.join(tmp, 'etc');
  fs.mkdirSync(root, { recursive: true });
  fs.mkdirSync(outside);
  fs.writeFileSync(path.join(outside, 'shadow'), 'SECRET');
});
afterEach(() => fs.rmSync(tmp, { recursive: true, force: true }));

const describeLinux = safefs.HAS_PROC ? describe : describe.skip;

describeLinux('pinned directories defeat symlink swaps (TOCTOU)', () => {
  test('swapping the directory for a symlink after pinning does not redirect writes', () => {
    fs.mkdirSync(path.join(root, 'd'));
    const dir = safefs.pinDir(root, path.join(root, 'd'));     // check + pin
    // attacker swaps d -> symlink to /etc-equivalent
    fs.renameSync(path.join(root, 'd'), path.join(root, 'd-moved'));
    fs.symlinkSync(outside, path.join(root, 'd'));
    fs.writeFileSync(dir.at('evil'), 'x');                      // use
    dir.close();
    expect(fs.existsSync(path.join(outside, 'evil'))).toBe(false);
    expect(fs.existsSync(path.join(root, 'd-moved', 'evil'))).toBe(true);
  });

  test('pinning a directory that resolves outside the root is refused', () => {
    fs.symlinkSync(outside, path.join(root, 'link'));
    expect(() => safefs.pinDir(root, path.join(root, 'link'))).toThrow(/outside allowed root/);
  });
});

describe('operations', () => {
  test('openRead refuses a symlinked final component', () => {
    fs.symlinkSync(path.join(outside, 'shadow'), path.join(root, 's'));
    expect(() => safefs.openRead(root, path.join(root, 's'))).toThrow(/symlink/);
  });

  test('openRead reads a regular file', () => {
    fs.writeFileSync(path.join(root, 'ok.txt'), 'hello');
    const { fd, stat } = safefs.openRead(root, path.join(root, 'ok.txt'));
    expect(stat.size).toBe(5);
    fs.closeSync(fd);
  });

  test('mkdirp refuses to traverse a symlinked component', () => {
    fs.symlinkSync(outside, path.join(root, 'link'));
    expect(() => safefs.mkdirp(root, path.join(root, 'link', 'cron.d'))).toThrow();
    expect(fs.existsSync(path.join(outside, 'cron.d'))).toBe(false);
  });

  test('writeFrom replaces a symlink at the destination instead of writing through it', () => {
    fs.symlinkSync(path.join(outside, 'shadow'), path.join(root, 'target'));
    const src = path.join(tmp, 'upload'); fs.writeFileSync(src, 'NEW');
    safefs.writeFrom(root, root, 'target', src);
    expect(fs.readFileSync(path.join(outside, 'shadow'), 'utf8')).toBe('SECRET');
    expect(fs.lstatSync(path.join(root, 'target')).isFile()).toBe(true);
    expect(fs.readdirSync(root).filter(n => n.startsWith('.zp-upload-'))).toEqual([]);
  });

  test('remove unlinks symlinks and deletes trees via a root-only trash dir', () => {
    fs.symlinkSync(outside, path.join(root, 'link'));
    safefs.remove(root, path.join(root, 'link'), path.join(tmp, 'www'));
    expect(fs.existsSync(path.join(outside, 'shadow'))).toBe(true);

    fs.mkdirSync(path.join(root, 'tree', 'sub'), { recursive: true });
    fs.writeFileSync(path.join(root, 'tree', 'sub', 'f'), 'x');
    safefs.remove(root, path.join(root, 'tree'), path.join(tmp, 'www'));
    expect(fs.existsSync(path.join(root, 'tree'))).toBe(false);
    const trash = path.join(tmp, 'www', '.zpanel-trash');
    expect(fs.statSync(trash).mode & 0o777).toBe(0o700);
    expect(fs.readdirSync(trash)).toEqual([]);
  });

  test('rename cannot move a file out of the root through a symlinked parent', () => {
    fs.symlinkSync(outside, path.join(root, 'link'));
    expect(() => safefs.rename(root, path.join(root, 'link', 'shadow'), path.join(root, 'stolen'))).toThrow();
    expect(fs.existsSync(path.join(outside, 'shadow'))).toBe(true);
  });
});
