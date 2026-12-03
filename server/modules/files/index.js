const fs    = require('fs');
const path  = require('path');
const { assertWithin, tenantRoot } = require('../../lib/paths');
const safefs = require('../../lib/safefs');
require('dotenv').config();

const FILE_ROOT = path.resolve(process.env.FILE_ROOT || '/var/www');

/**
 * Resolve a user-supplied path relative to `root` (defaults to FILE_ROOT) and
 * verify it stays inside it — including after symlinks on disk are resolved.
 * Throws a FORBIDDEN error on traversal or symlink escape.
 */
function safePath(userPath, root = FILE_ROOT, opts = {}) {
  const resolved = path.resolve(root, String(userPath).replace(/^\/+/, ''));
  return assertWithin(root, resolved, opts);
}

/** Root directory the given panel user may browse (admins: FILE_ROOT). */
function rootFor(user) {
  const root = tenantRoot(FILE_ROOT, user);
  fs.mkdirSync(root, { recursive: true });
  return root;
}

// All operations below go through lib/safefs, which pins each parent
// directory by file descriptor and verifies it via /proc/self/fd, so a symlink
// swapped in after safePath() has checked the path cannot redirect them.

// ── Directory listing ─────────────────────────────────────────────────────────

function listDir(userPath, root = FILE_ROOT) {
  const abs = safePath(userPath, root);
  return safefs.listDir(root, abs).map(({ dirent: e, stat }) => ({
    name:     e.name,
    type:     e.isDirectory() ? 'dir' : e.isSymbolicLink() ? 'symlink' : 'file',
    size:     stat?.size ?? 0,
    mode:     stat ? (stat.mode & 0o777).toString(8).padStart(3, '0') : '???',
    modified: stat?.mtime?.toISOString() ?? null,
  }));
}

// ── Read file as stream ───────────────────────────────────────────────────────

function readStream(userPath, root = FILE_ROOT) {
  const abs = safePath(userPath, root, { allowRoot: false });
  const { fd, stat } = safefs.openRead(root, abs);
  return { stream: fs.createReadStream(null, { fd }), stat, name: path.basename(abs) };
}

// ── Rename ────────────────────────────────────────────────────────────────────

function rename(fromPath, toPath, root = FILE_ROOT) {
  const absFrom = safePath(fromPath, root, { noFollowFinal: true, allowRoot: false });
  const absTo   = safePath(toPath,   root, { noFollowFinal: true, allowRoot: false });
  safefs.rename(root, absFrom, absTo);
}

// ── Delete ────────────────────────────────────────────────────────────────────

function remove(userPath, root = FILE_ROOT) {
  const abs = safePath(userPath, root, { noFollowFinal: true, allowRoot: false });
  // Trash lives at FILE_ROOT/.zpanel-trash: outside every tenant root
  // (usernames cannot contain '.'), so tenants cannot touch it.
  safefs.remove(root, abs, FILE_ROOT);
}

// ── Create directory ──────────────────────────────────────────────────────────

function mkdir(userPath, root = FILE_ROOT) {
  const abs = safePath(userPath, root);
  safefs.mkdirp(root, abs).close();
}

// ── Save uploaded file ────────────────────────────────────────────────────────
// multer writes to a temp path; this copies it into the destination dir.

function saveUpload(tempPath, destDir, originalName, root = FILE_ROOT) {
  const absDir  = safePath(destDir, root);
  // Strip any directory components from the original filename
  let safeName = path.basename(originalName).replace(/[^a-zA-Z0-9._-]/g, '_');
  if (safeName === '.' || safeName === '..' || !safeName) safeName = 'upload';
  const dest = safefs.writeFrom(root, absDir, safeName, tempPath);
  try { fs.unlinkSync(tempPath); } catch { /* already gone */ }
  return dest;
}

module.exports = { safePath, rootFor, listDir, readStream, rename, remove, mkdir, saveUpload, FILE_ROOT };
