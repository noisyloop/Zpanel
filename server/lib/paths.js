const fs   = require('fs');
const path = require('path');

// Characters we accept in any filesystem path that ends up in a config file
// (nginx, vsftpd, zone files) or on a command line. No whitespace, quotes,
// semicolons, braces or control characters.
const SAFE_PATH_RE = /^\/[a-zA-Z0-9/_.@+-]*$/;

function forbidden(msg) {
  return Object.assign(new Error(msg), { code: 'FORBIDDEN' });
}

function isWithin(root, p) {
  return p === root || p.startsWith(root.endsWith(path.sep) ? root : root + path.sep);
}

/**
 * Real path of `p`, or — if `p` does not exist yet — the real path of its
 * deepest existing ancestor with the remaining components appended. This
 * resolves every symlink that exists on disk, so a symlink planted inside a
 * tenant directory cannot be used to escape it.
 */
function realpathLoose(p) {
  const missing = [];
  let cur = p;
  for (;;) {
    try {
      return path.join(fs.realpathSync(cur), ...missing.reverse());
    } catch (err) {
      if (err.code !== 'ENOENT' && err.code !== 'ENOTDIR') throw err;
      const parent = path.dirname(cur);
      if (parent === cur) return p;
      missing.push(path.basename(cur));
      cur = parent;
    }
  }
}

/**
 * Resolve `candidate` (absolute) and make sure it — and whatever its existing
 * components point to on disk — stays inside `root`.
 *
 * opts.allowRoot     — accept `candidate === root` (default true)
 * opts.noFollowFinal — check the parent's real path instead of the final
 *                      component's, so a symlink itself can be removed/renamed
 *                      without following it.
 */
function assertWithin(root, candidate, opts = {}) {
  const { allowRoot = true, noFollowFinal = false } = opts;
  if (typeof candidate !== 'string' || /[\0-\x1f\x7f]/.test(candidate)) {
    throw forbidden('Invalid path');
  }
  const absRoot  = path.resolve(root);
  const resolved = path.resolve(candidate);

  if (!isWithin(absRoot, resolved)) throw forbidden('Path outside allowed root');
  if (!allowRoot && resolved === absRoot) throw forbidden('Path must be inside, not equal to, the allowed root');

  const realRoot = realpathLoose(absRoot);
  const real = noFollowFinal
    ? path.join(realpathLoose(path.dirname(resolved)), path.basename(resolved))
    : realpathLoose(resolved);
  if (!isWithin(realRoot, real)) throw forbidden('Path outside allowed root (symlink)');
  if (!allowRoot && real === realRoot) throw forbidden('Path must be inside, not equal to, the allowed root');

  return resolved;
}

/**
 * The directory a panel user may manage under `base` (e.g. VHOST_ROOT).
 * Admins get the whole base; everyone else gets base/<username>.
 */
function tenantRoot(base, user) {
  if (user.role === 'admin') return path.resolve(base);
  if (!/^[a-zA-Z0-9_-]{1,32}$/.test(String(user.username))) throw forbidden('Invalid username');
  return path.join(path.resolve(base), user.username);
}

/** Reject anything that is not a plain, config-safe absolute path. */
function assertConfigSafe(p, label = 'path') {
  if (typeof p !== 'string' || !SAFE_PATH_RE.test(p) || p.split('/').includes('..')) {
    throw forbidden(`Invalid ${label}: only letters, digits and / _ . @ + - are allowed`);
  }
  return p;
}

/** Recursively delete every symlink below `dir` (used after extracting untrusted archives). */
function stripSymlinks(dir) {
  let removed = 0;
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isSymbolicLink()) { fs.unlinkSync(p); removed++; }
    else if (e.isDirectory()) removed += stripSymlinks(p);
  }
  return removed;
}

module.exports = { assertWithin, tenantRoot, assertConfigSafe, realpathLoose, stripSymlinks, isWithin, forbidden };
