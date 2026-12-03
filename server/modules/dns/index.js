const fs   = require('fs');
const path = require('path');
const db   = require('../../db');

const ZONE_DIR = process.env.ZONE_DIR || '/etc/bind/zones';

// ── Record validation ─────────────────────────────────────────────────────────

// Every value is written verbatim into a BIND zone file, so none may contain
// line breaks, quotes, ';', '$' or other zone-file syntax.
const HOST_RE = /^[a-zA-Z0-9._-]{1,253}$/;
const VALIDATORS = {
  A:     v => /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/.test(v),
  AAAA:  v => /^[0-9a-fA-F:]{2,39}$/.test(v),
  CNAME: v => /^[a-zA-Z0-9._*-]{1,253}$/.test(v),
  MX:    v => HOST_RE.test(v),
  // Printable ASCII except '"' and '\\' (quoted on output)
  TXT:   v => /^[\x20-\x21\x23-\x5b\x5d-\x7e]{1,2048}$/.test(v),
  NS:    v => HOST_RE.test(v),
  // weight port target  (priority is stored separately)
  SRV:   v => /^\d{1,5} \d{1,5} [a-zA-Z0-9._-]{1,253}$/.test(v),
};

const NAME_RE = /^(@|\*|[a-zA-Z0-9_*]([a-zA-Z0-9_*-]{0,61}[a-zA-Z0-9_*])?)$/;

function validateRecord(type, name, value, ttl = 3600, priority = null) {
  if (typeof type !== 'string' || !Object.prototype.hasOwnProperty.call(VALIDATORS, type)) {
    throw new Error(`Unsupported record type: ${type}`);
  }
  if (typeof name !== 'string' || !NAME_RE.test(name)) throw new Error(`Invalid record name: ${name}`);
  if (typeof value !== 'string' || !VALIDATORS[type](value)) throw new Error(`Invalid ${type} record value`);
  if (!Number.isInteger(ttl) || ttl < 60 || ttl > 604800) throw new Error('Invalid TTL (60–604800)');
  if (priority !== null && (!Number.isInteger(priority) || priority < 0 || priority > 65535)) {
    throw new Error('Invalid priority (0–65535)');
  }
}

function toInt(v, fallback) {
  if (v === undefined || v === null || v === '') return fallback;
  return typeof v === 'number' ? v : (/^\d+$/.test(String(v)) ? parseInt(v, 10) : NaN);
}

// ── CRUD ──────────────────────────────────────────────────────────────────────

function addRecord(domainId, type, name, value, ttl = 3600, priority = null) {
  ttl      = toInt(ttl, 3600);
  priority = toInt(priority, null);
  validateRecord(type, name, value, ttl, priority);
  const row = db.prepare(
    `INSERT INTO dns_records (domain_id, type, name, value, ttl, priority)
     VALUES (?, ?, ?, ?, ?, ?)`
  ).run(domainId, type, name, value, ttl, priority);
  return db.prepare('SELECT * FROM dns_records WHERE id = ?').get(row.lastInsertRowid);
}

// Records are always addressed through their domain so one tenant cannot
// touch another tenant's record by guessing its id.
function updateRecord(domainId, id, fields) {
  const row = db.prepare('SELECT * FROM dns_records WHERE id = ? AND domain_id = ?').get(id, domainId);
  if (!row) throw new Error('Record not found');
  const type     = typeof fields.type === 'string' ? fields.type.toUpperCase() : row.type;
  const name     = fields.name  ?? row.name;
  const value    = fields.value ?? row.value;
  const ttl      = toInt(fields.ttl, row.ttl);
  const priority = fields.priority === undefined ? row.priority : toInt(fields.priority, null);
  validateRecord(type, name, value, ttl, priority);
  db.prepare(
    `UPDATE dns_records SET type=?, name=?, value=?, ttl=?, priority=? WHERE id=? AND domain_id=?`
  ).run(type, name, value, ttl, priority, id, domainId);
  return db.prepare('SELECT * FROM dns_records WHERE id = ?').get(id);
}

function deleteRecord(domainId, id) {
  const r = db.prepare('DELETE FROM dns_records WHERE id = ? AND domain_id = ?').run(id, domainId);
  if (r.changes === 0) throw new Error('Record not found');
}

function listRecords(domainId) {
  return db.prepare(
    'SELECT * FROM dns_records WHERE domain_id = ? ORDER BY type, name'
  ).all(domainId);
}

// ── Zone file generation ──────────────────────────────────────────────────────

/**
 * Build a BIND9-compatible zone file string from a set of records.
 * `serial` is YYYYMMDDNN format, incremented on each write.
 */
function buildZoneFile(domain, adminEmail, records, serial) {
  const fqdn    = domain.endsWith('.') ? domain : `${domain}.`;
  // SOA RNAME: only hostname-safe characters survive
  const email   = (adminEmail || `hostmaster.${domain}`).replace('@', '.')
    .replace(/[^a-zA-Z0-9.-]/g, '-').replace(/\.?$/, '.');
  const soa = `\
$ORIGIN ${fqdn}
$TTL 3600
@   IN  SOA ns1.${domain}. ${email} (
        ${serial}   ; serial
        3600        ; refresh
        900         ; retry
        604800      ; expire
        300 )       ; negative TTL
`;

  const lines = records.map(r => {
    // Re-validate on output so rows written before this check can't inject
    validateRecord(r.type, r.name, r.value, r.ttl, r.priority ?? null);
    const name  = r.name === '@' ? '@' : r.name;
    const prio  = r.priority != null ? `${r.priority} ` : '';
    const value = r.value.endsWith('.') ? r.value : (
      ['MX','NS','CNAME'].includes(r.type) ? `${r.value}.` : r.value
    );
    const txtVal = r.type === 'TXT' ? `"${r.value}"` : value;
    return `${name.padEnd(20)} ${String(r.ttl).padEnd(8)} IN  ${r.type.padEnd(8)} ${prio}${r.type === 'TXT' ? txtVal : value}`;
  });

  return soa + '\n' + lines.join('\n') + '\n';
}

function makeSerial() {
  const now = new Date();
  const d = now.toISOString().slice(0, 10).replace(/-/g, '');
  // Use seconds-of-day as the two-digit NN (capped at 99)
  const nn = String(Math.floor((now % 86400000) / 864000)).padStart(2, '0');
  return parseInt(d + nn, 10);
}

function zonePath(domain) {
  if (!/^[a-zA-Z0-9.-]+$/.test(domain)) throw new Error('Invalid zone name');
  return path.join(ZONE_DIR, `db.${domain}`);
}

function writeZoneFile(domain, adminEmail, records) {
  fs.mkdirSync(ZONE_DIR, { recursive: true });
  const filePath = zonePath(domain);
  const serial   = makeSerial();
  const content  = buildZoneFile(domain, adminEmail, records, serial);
  fs.writeFileSync(filePath, content, { mode: 0o644 });
  return { filePath, serial };
}

function readZoneFile(domain) {
  let filePath;
  try { filePath = zonePath(domain); } catch { return null; }
  return fs.existsSync(filePath) ? fs.readFileSync(filePath, 'utf8') : null;
}

function removeZoneFile(domain) {
  const filePath = zonePath(domain);
  try { fs.unlinkSync(filePath); } catch { /* already gone */ }
}

module.exports = {
  addRecord, updateRecord, deleteRecord, listRecords,
  buildZoneFile, writeZoneFile, readZoneFile, removeZoneFile,
  validateRecord, makeSerial, ZONE_DIR,
};
