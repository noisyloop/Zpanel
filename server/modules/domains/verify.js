/**
 * Domain ownership verification.
 *
 * Without it, any tenant could add any domain name that nobody on the panel
 * had claimed yet — another customer's future domain, a well-known brand,
 * or a sub-name of another tenant's domain — and get a vhost, mail routing
 * and a TLS certificate for it.
 *
 * Flow (non-admin users, when verification is required):
 *   1. POST /api/domains            → 202 + a claim { txt_name, txt_value }
 *   2. user publishes TXT  _zpanel-challenge.<domain>  "<token>"  at their DNS host
 *   3. POST /api/domains/claims/:id/verify → we resolve the TXT; on match the
 *      domain is created and every other pending claim for it is discarded.
 * Pending claims reserve nothing, so they cannot be used to squat a name.
 *
 * Exempt: admins, and names under a domain the same user already owns
 * (e.g. blog.example.com when example.com is theirs).
 * Always refused (verification or not): names under ANOTHER user's domain.
 */

const crypto = require('crypto');
const dnsPromises = require('dns').promises;
const db = require('../../db');

const CHALLENGE_PREFIX = '_zpanel-challenge';
const CLAIM_TTL_DAYS   = 7;


function verificationRequired() {
  return (process.env.DOMAIN_VERIFICATION || 'required').toLowerCase() !== 'off';
}

// Overridable for tests.
let resolveTxt = name => dnsPromises.resolveTxt(name);
function setResolver(fn) { resolveTxt = fn; }

/** All proper parent names: a.b.example.com → [b.example.com, example.com] */
function parentNames(domain) {
  const labels = domain.replace(/^\*\./, '').split('.');
  const out = [];
  for (let i = 1; i < labels.length - 1; i++) out.push(labels.slice(i).join('.'));
  return out;
}

/**
 * Who already controls `domain` or a parent of it?
 * Returns { owner: 'self' | 'other' | null }.
 */
function parentOwnership(userId, domain) {
  for (const p of parentNames(domain)) {
    const row = db.prepare('SELECT user_id FROM domains WHERE lower(domain) = lower(?)').get(p);
    if (row) return { owner: row.user_id === userId ? 'self' : 'other', parent: p };
  }
  return { owner: null };
}

/** Does this create need a DNS proof? Throws if it must be refused outright. */
function needsVerification(user, domain) {
  const parent = parentOwnership(user.sub, domain);
  if (parent.owner === 'other' && user.role !== 'admin') {
    throw Object.assign(new Error(`${domain} is under ${parent.parent}, which belongs to another account`), { code: 'FORBIDDEN' });
  }
  if (user.role === 'admin' || !verificationRequired()) return false;
  return parent.owner !== 'self';
}

function createClaim(userId, domain, docRoot) {
  db.prepare(`DELETE FROM domain_claims WHERE created_at < datetime('now', ?)`).run(`-${CLAIM_TTL_DAYS} days`);
  const token = 'zpanel-verify=' + crypto.randomBytes(16).toString('hex');
  db.prepare(`
    INSERT INTO domain_claims (user_id, domain, doc_root, token) VALUES (?, ?, ?, ?)
    ON CONFLICT(user_id, domain) DO UPDATE SET doc_root = excluded.doc_root
  `).run(userId, domain.toLowerCase(), docRoot ?? null, token);
  return describe(db.prepare('SELECT * FROM domain_claims WHERE user_id = ? AND domain = ?').get(userId, domain.toLowerCase()));
}

function describe(claim) {
  return {
    id: claim.id,
    domain: claim.domain,
    txt_name: `${CHALLENGE_PREFIX}.${claim.domain.replace(/^\*\./, '')}`,
    txt_value: claim.token,
    created_at: claim.created_at,
  };
}

function listClaims(userId) {
  return db.prepare('SELECT * FROM domain_claims WHERE user_id = ? ORDER BY id DESC').all(userId).map(describe);
}

function getClaim(id, userId) {
  return db.prepare('SELECT * FROM domain_claims WHERE id = ? AND user_id = ?').get(id, userId);
}

function deleteClaim(id, userId) {
  return db.prepare('DELETE FROM domain_claims WHERE id = ? AND user_id = ?').run(id, userId).changes > 0;
}

/** Resolve the challenge TXT and compare. Never throws for DNS errors. */
async function checkClaim(claim, timeoutMs = 5000) {
  const name = `${CHALLENGE_PREFIX}.${claim.domain.replace(/^\*\./, '')}`;
  let records;
  try {
    records = await Promise.race([
      resolveTxt(name),
      new Promise((_, rej) => setTimeout(() => rej(new Error('DNS timeout')), timeoutMs)),
    ]);
  } catch (err) {
    return { ok: false, reason: `No TXT record found at ${name} (${err.code || err.message})` };
  }
  const values = records.map(chunks => chunks.join(''));
  const want = Buffer.from(claim.token);
  const ok = values.some(v => {
    const got = Buffer.from(v.trim());
    return got.length === want.length && crypto.timingSafeEqual(got, want);
  });
  return ok ? { ok: true } : { ok: false, reason: `TXT at ${name} does not contain the expected value` };
}

/** After a successful verification, nobody else's pending claim survives. */
function clearClaims(domain) {
  db.prepare('DELETE FROM domain_claims WHERE domain = ?').run(domain.toLowerCase());
}

module.exports = {
  verificationRequired, needsVerification, parentOwnership,
  createClaim, listClaims, getClaim, deleteClaim, checkClaim, clearClaims,
  setResolver, CHALLENGE_PREFIX,
};
