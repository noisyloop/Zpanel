/**
 * Race-free filesystem operations confined to a root directory.
 *
 * Checking a path (realpath / lstat) and then using it is a time-of-check /
 * time-of-use race: a tenant who can write inside their own tree (cron job,
 * app, FTP) can swap a directory for a symlink to /etc between the two steps.
 *
 * Node has no openat()/renameat(), so we emulate them the standard Linux way:
 *   1. open the parent DIRECTORY and get a file descriptor;
 *   2. readlink(/proc/self/fd/N) tells us where that fd really points —
 *      verify it is inside the root (this cannot be raced: the fd is pinned);
 *   3. perform the operation on "/proc/self/fd/N/<single name>", which the
 *      kernel resolves relative to the pinned directory, and use O_NOFOLLOW
 *      for the final component.
 *
 * Directory deletion first moves the tree (via the pinned parent) into a
 * root-only trash directory the tenant cannot reach, then deletes it there.
 *
 * Requires Linux /proc. Elsewhere, falls back to check-then-use (documented).
 */

const fs     = require('fs');
const path   = require('path');
const crypto = require('crypto');
const { isWithin, realpathLoose } = require('./paths');

const { O_RDONLY, O_DIRECTORY, O_NOFOLLOW, O_WRONLY, O_CREAT, O_EXCL } = fs.constants;

const HAS_PROC = fs.existsSync('/proc/self/fd');

function forbidden(msg = 'Path outside allowed root') {
  return Object.assign(new Error(msg), { code: 'FORBIDDEN' });
}

function checkName(name) {
  if (!name || name === '.' || name === '..' || name.includes('/') || name.includes('\0')) {
    throw forbidden('Invalid file name');
  }
  return name;
}

/**
 * Open `dirAbs` (absolute) as a pinned directory and verify it lies inside
 * `root`. Returns { fd, real, at(name), close() }.
 * With nofollow, a symlink as the final component is rejected.
 */
function pinDir(root, dirAbs, { nofollow = false } = {}) {
  const realRoot = realpathLoose(path.resolve(root));
  const fd = fs.openSync(dirAbs, O_RDONLY | O_DIRECTORY | (nofollow ? O_NOFOLLOW : 0));
  let real;
  try {
    real = HAS_PROC ? fs.readlinkSync(`/proc/self/fd/${fd}`) : fs.realpathSync(dirAbs);
    if (!isWithin(realRoot, real)) throw forbidden('Path outside allowed root (symlink)');
  } catch (err) {
    fs.closeSync(fd);
    throw err;
  }
  const base = HAS_PROC ? `/proc/self/fd/${fd}` : real;
  return {
    fd, real, realRoot, self: base,
    at: name => path.join(base, checkName(name)),
    close: () => { try { fs.closeSync(fd); } catch { /* already closed */ } },
  };
}

/** Pin the parent of `abs` and hand back { dir, name }. */
function pinParent(root, abs) {
  const dir = pinDir(root, path.dirname(abs));
  return { dir, name: path.basename(abs) };
}

/** Walk `rel` components from root, creating dirs, never following symlinks. */
function mkdirp(root, abs) {
  const rootAbs = path.resolve(root);
  const rel = path.relative(rootAbs, abs);
  if (rel.startsWith('..') || path.isAbsolute(rel)) throw forbidden();
  let cur = pinDir(root, rootAbs);
  try {
    for (const part of rel.split(path.sep).filter(Boolean)) {
      try { fs.mkdirSync(cur.at(part), { mode: 0o755 }); } catch (e) { if (e.code !== 'EEXIST') throw e; }
      const next = pinDir(root, cur.at(part), { nofollow: true });
      cur.close();
      cur = next;
    }
    return cur; // caller closes
  } catch (err) {
    cur.close();
    if (err.code === 'ELOOP' || err.code === 'ENOTDIR') throw forbidden('Path component is a symlink or file');
    throw err;
  }
}

function listDir(root, abs) {
  const dir = pinDir(root, abs);
  try {
    return fs.readdirSync(dir.self, { withFileTypes: true }).map(e => {
      let stat = null;
      try { stat = fs.lstatSync(dir.at(e.name)); } catch { /* vanished */ }
      return { dirent: e, stat };
    });
  } finally {
    dir.close();
  }
}

/** Open a regular file for reading without following any swapped symlink. */
function openRead(root, abs) {
  const { dir, name } = pinParent(root, abs);
  let fd;
  try {
    fd = fs.openSync(dir.at(name), O_RDONLY | O_NOFOLLOW);
  } catch (err) {
    if (err.code === 'ELOOP') throw forbidden('Refusing to follow a symlink');
    throw err;
  } finally {
    dir.close();
  }
  const stat = fs.fstatSync(fd);
  if (stat.isDirectory()) { fs.closeSync(fd); throw Object.assign(new Error('Is a directory'), { code: 'EISDIR' }); }
  if (!stat.isFile())     { fs.closeSync(fd); throw forbidden('Not a regular file'); }
  return { fd, stat };
}

/** Copy `srcFile` (trusted temp path) into dirAbs/name atomically. */
function writeFrom(root, dirAbs, name, srcFile) {
  const dir = mkdirp(root, dirAbs);
  const tmpName = `.zp-upload-${crypto.randomBytes(8).toString('hex')}`;
  try {
    const out = fs.openSync(dir.at(tmpName), O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o644);
    try {
      const inFd = fs.openSync(srcFile, O_RDONLY);
      try {
        const buf = Buffer.allocUnsafe(1 << 16);
        let n;
        while ((n = fs.readSync(inFd, buf, 0, buf.length, null)) > 0) fs.writeSync(out, buf, 0, n);
      } finally { fs.closeSync(inFd); }
    } finally { fs.closeSync(out); }
    // An existing symlink at the target is replaced by rename(), never followed.
    fs.renameSync(dir.at(tmpName), dir.at(checkName(name)));
    return path.join(dir.real, name);
  } catch (err) {
    try { fs.unlinkSync(dir.at(tmpName)); } catch { /* never created */ }
    throw err;
  } finally {
    dir.close();
  }
}

function rename(root, fromAbs, toAbs) {
  const a = pinParent(root, fromAbs);
  let b;
  try {
    b = pinParent(root, toAbs);
    fs.renameSync(a.dir.at(a.name), b.dir.at(b.name));
  } finally {
    a.dir.close();
    if (b) b.dir.close();
  }
}

function trashDir(root) {
  const t = path.join(path.resolve(root), '.zpanel-trash');
  try { fs.mkdirSync(t, { mode: 0o700 }); } catch (e) { if (e.code !== 'EEXIST') throw e; }
  const st = fs.lstatSync(t);
  if (!st.isDirectory() || st.uid !== process.getuid()) throw new Error('Trash directory is not panel-owned');
  fs.chmodSync(t, 0o700);
  return t;
}

/**
 * Remove a file, symlink or directory tree. Symlinks are unlinked, never
 * followed. Trees are moved into `trashRoot` (root-only, same filesystem)
 * before deletion so the tenant cannot redirect the recursive delete.
 */
function remove(root, abs, trashRoot = root) {
  const { dir, name } = pinParent(root, abs);
  try {
    const st = fs.lstatSync(dir.at(name));
    if (!st.isDirectory()) { fs.unlinkSync(dir.at(name)); return; }
    let target;
    try {
      target = path.join(trashDir(trashRoot), crypto.randomBytes(12).toString('hex'));
      fs.renameSync(dir.at(name), target);
    } catch (err) {
      if (err.code !== 'EXDEV') throw err;
      target = dir.at(name); // different filesystem: delete in place
    }
    fs.rmSync(target, { recursive: true, force: true });
  } finally {
    dir.close();
  }
}

module.exports = { pinDir, mkdirp, listDir, openRead, writeFrom, rename, remove, HAS_PROC };
