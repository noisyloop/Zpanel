const fs    = require('fs');
const path  = require('path');
const { assertWithin, tenantRoot } = require('../../lib/paths');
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

// ── Directory listing ─────────────────────────────────────────────────────────

function listDir(userPath, root = FILE_ROOT) {
  const abs = safePath(userPath, root);
  const entries = fs.readdirSync(abs, { withFileTypes: true });
  return entries.map(e => {
    const fullPath = path.join(abs, e.name);
    let stat;
    // lstat: never follow symlinks when describing entries
    try { stat = fs.lstatSync(fullPath); } catch { stat = null; }
    return {
      name:     e.name,
      type:     e.isDirectory() ? 'dir' : e.isSymbolicLink() ? 'symlink' : 'file',
      size:     stat?.size ?? 0,
      mode:     stat ? (stat.mode & 0o777).toString(8).padStart(3, '0') : '???',
      modified: stat?.mtime?.toISOString() ?? null,
    };
  });
}

// ── Read file as stream ───────────────────────────────────────────────────────

function readStream(userPath, root = FILE_ROOT) {
  const abs  = safePath(userPath, root);
  const stat = fs.statSync(abs);
  if (stat.isDirectory()) throw Object.assign(new Error('Is a directory'), { code: 'EISDIR' });
  if (!stat.isFile())     throw Object.assign(new Error('Not a regular file'), { code: 'FORBIDDEN' });
  return { stream: fs.createReadStream(abs), stat, name: path.basename(abs) };
}

// ── Rename ────────────────────────────────────────────────────────────────────

function rename(fromPath, toPath, root = FILE_ROOT) {
  const absFrom = safePath(fromPath, root, { noFollowFinal: true, allowRoot: false });
  const absTo   = safePath(toPath,   root, { noFollowFinal: true, allowRoot: false });
  fs.renameSync(absFrom, absTo);
}

// ── Delete ────────────────────────────────────────────────────────────────────

function remove(userPath, root = FILE_ROOT) {
  const abs  = safePath(userPath, root, { noFollowFinal: true, allowRoot: false });
  const stat = fs.lstatSync(abs);
  if (stat.isDirectory()) {
    fs.rmSync(abs, { recursive: true, force: true });
  } else {
    fs.unlinkSync(abs); // removes a symlink itself, never its target
  }
}

// ── Create directory ──────────────────────────────────────────────────────────

function mkdir(userPath, root = FILE_ROOT) {
  const abs = safePath(userPath, root);
  fs.mkdirSync(abs, { recursive: true });
}

// ── Save uploaded file ────────────────────────────────────────────────────────
// multer writes to a temp path; this moves it to the destination dir.

function saveUpload(tempPath, destDir, originalName, root = FILE_ROOT) {
  const absDir  = safePath(destDir, root);
  // Strip any directory components from the original filename
  let safeName = path.basename(originalName).replace(/[^a-zA-Z0-9._-]/g, '_');
  if (safeName === '.' || safeName === '..' || !safeName) safeName = 'upload';
  fs.mkdirSync(absDir, { recursive: true });
  const destPath = assertWithin(root, path.join(absDir, safeName), { noFollowFinal: true });
  // Never write through an existing symlink at the destination
  try { if (fs.lstatSync(destPath).isSymbolicLink()) fs.unlinkSync(destPath); } catch { /* absent */ }
  try {
    fs.renameSync(tempPath, destPath);
  } catch (err) {
    if (err.code !== 'EXDEV') throw err;
    fs.copyFileSync(tempPath, destPath);
    fs.unlinkSync(tempPath);
  }
  return destPath;
}

module.exports = { safePath, rootFor, listDir, readStream, rename, remove, mkdir, saveUpload, FILE_ROOT };
