const express = require('express');
const { requireAuth, requireAdmin, audit } = require('../../auth');
const domains = require('./index');
const vhost   = require('./vhost');
const dns     = require('../dns');
const db      = require('../../db');
const { tenantRoot } = require('../../lib/paths');
const verify  = require('./verify');
const rateLimit = require('express-rate-limit');

// DNS lookups on demand: keep them cheap for us and for resolvers
const verifyLimiter = rateLimit({ windowMs: 60 * 1000, max: 10, standardHeaders: true, legacyHeaders: false });

const userRoot = req => tenantRoot(vhost.VHOST_ROOT, req.user);

const router = express.Router();

// GET /api/domains — list domains for current user (admin sees all)
router.get('/', requireAuth, (req, res) => {
  const rows = req.user.role === 'admin'
    ? domains.listAll()
    : domains.list(req.user.sub);
  res.json(rows);
});

// Create the domain row, deploy its vhost and seed DNS. Shared by direct
// creation and by a successful ownership verification.
async function provisionDomain(user, ip, domain, docRoot) {
  const root = tenantRoot(vhost.VHOST_ROOT, user);
  const row  = domains.create(user.sub, user.username, domain, { docRoot, root });

  // Deploy vhost (best-effort — panel works even without nginx available in dev)
  let vhostWarning = null;
  try {
    await vhost.deployVhost(domain, row.doc_root, { root }, { user: user.username, ip });
  } catch (err) {
    vhostWarning = err.message;
  }

  // Seed default DNS records (A record placeholder)
  try {
    const serverIp = process.env.SERVER_IP || '127.0.0.1';
    dns.addRecord(row.id, 'A', '@', serverIp, 3600);
    dns.addRecord(row.id, 'A', 'www', serverIp, 3600);
    dns.writeZoneFile(domain, user.username, db.prepare('SELECT * FROM dns_records WHERE domain_id = ?').all(row.id));
  } catch { /* non-fatal — zone generation optional */ }

  verify.clearClaims(domain);
  return { row, vhostWarning };
}

// POST /api/domains — add domain + deploy vhost.
// Non-admins adding a name they don't already control get 202 + a DNS TXT
// challenge instead (see verify.js).
router.post('/', requireAuth, async (req, res) => {
  const { docRoot } = req.body;
  if (typeof req.body.domain !== 'string' || !req.body.domain) return res.status(400).json({ error: 'domain required' });
  const domain = req.body.domain.trim().toLowerCase();

  try {
    vhost.safeDomain(domain);
    // Validate docRoot now so a claim can't carry a bad path to verification time
    if (docRoot !== undefined && docRoot !== null && docRoot !== '') vhost.safeDocRoot(docRoot, userRoot(req));
  } catch (err) {
    return res.status(400).json({ error: err.message });
  }

  if (domains.getByDomain(domain)) {
    return res.status(409).json({ error: 'Domain already exists' });
  }

  let needsProof;
  try {
    needsProof = verify.needsVerification(req.user, domain);
  } catch (err) {
    return res.status(403).json({ error: err.message });
  }
  if (needsProof) {
    const claim = verify.createClaim(req.user.sub, domain, docRoot || null);
    audit(req, 'domain_claim', domain, null, 'pending');
    return res.status(202).json({
      verification_required: true,
      claim,
      instructions: `Publish a TXT record ${claim.txt_name} with value "${claim.txt_value}" at your DNS provider, then verify.`,
    });
  }

  try {
    const { row, vhostWarning } = await provisionDomain(req.user, req.ip, domain, docRoot);
    audit(req, 'domain_create', domain, { docRoot: row.doc_root }, 'ok');
    res.status(201).json({ domain: row, vhostWarning });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

// GET /api/domains/claims — caller's pending ownership proofs
router.get('/claims', requireAuth, (req, res) => {
  res.json(verify.listClaims(req.user.sub));
});

// POST /api/domains/claims/:id/verify — check the TXT record; create on success
router.post('/claims/:id/verify', requireAuth, verifyLimiter, async (req, res) => {
  const claim = verify.getClaim(parseInt(req.params.id, 10), req.user.sub);
  if (!claim) return res.status(404).json({ error: 'Claim not found' });
  if (domains.getByDomain(claim.domain)) {
    verify.deleteClaim(claim.id, req.user.sub);
    return res.status(409).json({ error: 'Domain already exists' });
  }
  const result = await verify.checkClaim(claim);
  if (!result.ok) {
    audit(req, 'domain_verify', claim.domain, null, 'failed');
    return res.status(422).json({ error: result.reason });
  }
  try {
    const { row, vhostWarning } = await provisionDomain(req.user, req.ip, claim.domain, claim.doc_root || undefined);
    audit(req, 'domain_verify', claim.domain, { docRoot: row.doc_root }, 'ok');
    res.status(201).json({ domain: row, vhostWarning });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
});

// DELETE /api/domains/claims/:id — abandon a pending claim
router.delete('/claims/:id', requireAuth, (req, res) => {
  if (!verify.deleteClaim(parseInt(req.params.id, 10), req.user.sub)) {
    return res.status(404).json({ error: 'Claim not found' });
  }
  res.json({ ok: true });
});

// DELETE /api/domains/:id — remove domain, vhost, DNS zone
router.delete('/:id', requireAuth, async (req, res) => {
  const row = domains.get(parseInt(req.params.id, 10));
  if (!row) return res.status(404).json({ error: 'Not found' });
  if (row.user_id !== req.user.sub && req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Forbidden' });
  }

  try {
    await vhost.removeVhost(row.domain, { user: req.user.username, ip: req.ip });
  } catch { /* best-effort */ }

  try { dns.removeZoneFile(row.domain); } catch { /* best-effort */ }

  domains.remove(row.id);
  audit(req, 'domain_delete', row.domain, null, 'ok');
  res.json({ ok: true });
});

// GET /api/domains/:id/vhost — show generated nginx config
router.get('/:id/vhost', requireAuth, (req, res) => {
  const row = domains.get(parseInt(req.params.id, 10));
  if (!row) return res.status(404).json({ error: 'Not found' });
  if (row.user_id !== req.user.sub && req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Forbidden' });
  }
  const config = vhost.readVhostFile(row.domain) ||
    vhost.buildVhostConfig(row.domain, row.doc_root);
  res.json({ domain: row.domain, config });
});

// POST /api/domains/:id/subdomains — create a subdomain under this domain
router.post('/:id/subdomains', requireAuth, async (req, res) => {
  const parent = domains.get(parseInt(req.params.id, 10));
  if (!parent) return res.status(404).json({ error: 'Parent domain not found' });
  if (parent.user_id !== req.user.sub && req.user.role !== 'admin') {
    return res.status(403).json({ error: 'Forbidden' });
  }

  const { docRoot, wildcard } = req.body;
  const subdomain = typeof req.body.subdomain === 'string' ? req.body.subdomain.trim().toLowerCase() : '';
  if (!subdomain && !wildcard) return res.status(400).json({ error: 'subdomain required' });

  const fullDomain = wildcard ? `*.${parent.domain}` : `${subdomain}.${parent.domain}`;

  try { vhost.safeDomain(fullDomain); } catch (err) {
    return res.status(400).json({ error: err.message });
  }

  if (domains.getByDomain(fullDomain)) {
    return res.status(409).json({ error: 'Subdomain already exists' });
  }

  const username = req.user.username;
  const defaultRoot = require('path').join(
    vhost.VHOST_ROOT, username, parent.domain, wildcard ? '_wildcard' : subdomain
  );

  let row;
  try {
    row = domains.create(req.user.sub, username, fullDomain, {
      docRoot: docRoot || defaultRoot,
      root: userRoot(req),
      isSubdomain: true,
      parentDomain: parent.domain,
    });
  } catch (err) {
    return res.status(400).json({ error: err.message });
  }

  // Add DNS A record for subdomain
  try {
    const serverIp = process.env.SERVER_IP || '127.0.0.1';
    const recordName = wildcard ? '*' : subdomain;
    dns.addRecord(parent.id, 'A', recordName, serverIp, 3600);
    const allRecords = db.prepare('SELECT * FROM dns_records WHERE domain_id = ?').all(parent.id);
    dns.writeZoneFile(parent.domain, username, allRecords);
  } catch { /* non-fatal */ }

  let vhostWarning = null;
  try {
    await vhost.deployVhost(fullDomain, row.doc_root, { root: userRoot(req) }, { user: username, ip: req.ip });
  } catch (err) { vhostWarning = err.message; }

  audit(req, 'subdomain_create', fullDomain, { parent: parent.domain }, 'ok');
  res.status(201).json({ domain: row, vhostWarning });
});

module.exports = router;
