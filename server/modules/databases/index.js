const db     = require('../../db');
const crypto = require('crypto');

// ── Name sanitisation ─────────────────────────────────────────────────────────
// MySQL identifiers: letters, digits, underscores, max 64 chars.
// We enforce a tighter pattern to prevent any injection.

const IDENT_RE = /^[a-zA-Z0-9_]{1,48}$/;

function sanitise(name, label) {
  if (typeof name !== 'string' || !IDENT_RE.test(name)) {
    throw new Error(`Invalid ${label}: only letters, digits and underscores allowed (max 48 chars)`);
  }
  return name;
}

// Names that must never be created/claimed through the panel (case-insensitive;
// MySQL schema names are case-insensitive on some platforms).
const RESERVED = new Set([
  'mysql', 'sys', 'information_schema', 'performance_schema', 'phpmyadmin',
  'root', 'admin', 'debian_sys_maint', 'mysql_sys', 'mariadb_sys',
]);

function assertNotReserved(name, label) {
  if (RESERVED.has(name.toLowerCase())) throw new Error(`${label} "${name}" is reserved`);
}

// ── MySQL connection ──────────────────────────────────────────────────────────

let mysql = null;

function getConn() {
  if (mysql) return mysql;
  try {
    // Optional peer dependency — not installed by default; used in production.
    const m = require('mysql2/promise');
    mysql = m.createPool({
      host:     process.env.MYSQL_HOST     || '127.0.0.1',
      port:     parseInt(process.env.MYSQL_PORT || '3306', 10),
      user:     process.env.MYSQL_ROOT_USER || 'root',
      password: process.env.MYSQL_ROOT_PASS || '',
      multipleStatements: false,
    });
    return mysql;
  } catch {
    throw new Error('mysql2 not installed — run: npm install mysql2');
  }
}

// ── Provisioning ──────────────────────────────────────────────────────────────

async function createDatabase(userId, dbNameRaw, dbUserRaw, dbPasswordRaw) {
  const dbName = sanitise(dbNameRaw, 'database name');
  const dbUser = sanitise(dbUserRaw, 'database user');
  assertNotReserved(dbName, 'Database name');
  assertNotReserved(dbUser, 'Database user');
  if (typeof dbPasswordRaw !== 'string' || dbPasswordRaw.length < 8) {
    throw new Error('Database password must be at least 8 characters');
  }

  // Check for uniqueness in our metadata DB first
  if (db.prepare('SELECT id FROM databases WHERE lower(db_name) = lower(?)').get(dbName)) {
    throw new Error(`Database "${dbName}" already exists`);
  }
  if (db.prepare('SELECT id FROM databases WHERE lower(db_user) = lower(?)').get(dbUser)) {
    throw new Error(`Database user "${dbUser}" already exists`);
  }

  const pool = getConn();
  const conn = await pool.getConnection();
  try {
    // No "IF NOT EXISTS": if the schema or account already exists in MySQL
    // (created outside the panel, or a system account) we must fail rather
    // than grant the caller privileges on — or later DROP — something they
    // don't own.
    await conn.query(`CREATE DATABASE \`${dbName}\``);
    try {
      await conn.query(`CREATE USER ?@'localhost' IDENTIFIED BY ?`, [dbUser, dbPasswordRaw]);
    } catch (err) {
      await conn.query(`DROP DATABASE \`${dbName}\``).catch(() => {});
      throw new Error(`Could not create database user "${dbUser}" (it may already exist)`);
    }
    await conn.query(
      `GRANT ALL PRIVILEGES ON \`${dbName}\`.* TO ?@'localhost'`,
      [dbUser]
    );
    await conn.query('FLUSH PRIVILEGES');
  } catch (err) {
    if (err.code === 'ER_DB_CREATE_EXISTS') throw new Error(`Database "${dbName}" already exists`);
    throw err;
  } finally {
    conn.release();
  }

  const row = db.prepare(
    `INSERT INTO databases (user_id, db_name, db_user) VALUES (?, ?, ?)`
  ).run(userId, dbName, dbUser);

  return db.prepare('SELECT * FROM databases WHERE id = ?').get(row.lastInsertRowid);
}

async function dropDatabase(id) {
  const row = db.prepare('SELECT * FROM databases WHERE id = ?').get(id);
  if (!row) throw new Error('Database not found');

  sanitise(row.db_name, 'database name');
  sanitise(row.db_user, 'database user');

  const pool = getConn();
  const conn = await pool.getConnection();
  try {
    await conn.query(`DROP DATABASE IF EXISTS \`${row.db_name}\``);
    await conn.query(`DROP USER IF EXISTS ?@'localhost'`, [row.db_user]);
    await conn.query('FLUSH PRIVILEGES');
  } finally {
    conn.release();
  }

  db.prepare('DELETE FROM databases WHERE id = ?').run(id);
  return row;
}

// Revoke a tenant's MySQL login but keep their data (used when a panel user
// is deleted without purge).
async function dropDbUser(dbUserRaw) {
  const dbUser = sanitise(dbUserRaw, 'database user');
  assertNotReserved(dbUser, 'Database user');
  const conn = await getConn().getConnection();
  try {
    await conn.query(`DROP USER IF EXISTS ?@'localhost'`, [dbUser]);
    await conn.query('FLUSH PRIVILEGES');
  } finally {
    conn.release();
  }
}

function listDatabases(userId) {
  return db.prepare('SELECT * FROM databases WHERE user_id = ? ORDER BY db_name').all(userId);
}

function listAllDatabases() {
  return db.prepare('SELECT * FROM databases ORDER BY db_name').all();
}

// ── Table & row count info ────────────────────────────────────────────────────

async function getTables(dbName) {
  sanitise(dbName, 'database name');
  const pool = getConn();
  const conn = await pool.getConnection();
  try {
    const [rows] = await conn.query(
      `SELECT TABLE_NAME AS name,
              TABLE_ROWS  AS approx_rows,
              ROUND((DATA_LENGTH + INDEX_LENGTH) / 1024, 1) AS size_kb
       FROM information_schema.TABLES
       WHERE TABLE_SCHEMA = ?
       ORDER BY TABLE_NAME`,
      [dbName]
    );
    return rows;
  } finally {
    conn.release();
  }
}

// ── Safe query runner ─────────────────────────────────────────────────────────
// Only SELECT, SHOW, DESCRIBE, EXPLAIN allowed — no DDL/DML via this endpoint.

//
// SECURITY: the query runs on a connection authenticated as the database's
// OWN MySQL user (password supplied by the caller), never as root. MySQL's
// grants then confine it to that one schema, so "SELECT * FROM mysql.user",
// other tenants' schemas, LOAD_FILE and INTO OUTFILE are all refused by the
// server itself. The keyword filter below is only a convenience check.

const SAFE_QUERY_RE = /^\s*(SELECT|SHOW|DESCRIBE|DESC|EXPLAIN)\s/i;

async function runQuery(dbName, dbUser, dbPassword, query) {
  sanitise(dbName, 'database name');
  sanitise(dbUser, 'database user');
  if (typeof query !== 'string' || !SAFE_QUERY_RE.test(query)) {
    throw new Error('Only SELECT, SHOW, DESCRIBE, and EXPLAIN are allowed in the query runner');
  }
  if (query.length > 4096) throw new Error('Query too long (max 4096 chars)');
  if (typeof dbPassword !== 'string' || !dbPassword) throw new Error('Database password required');

  let m;
  try { m = require('mysql2/promise'); } catch { throw new Error('mysql2 not installed — run: npm install mysql2'); }
  let conn;
  try {
    conn = await m.createConnection({
      host:     process.env.MYSQL_HOST || '127.0.0.1',
      port:     parseInt(process.env.MYSQL_PORT || '3306', 10),
      user:     dbUser,
      password: dbPassword,
      database: dbName,
      multipleStatements: false,
    });
  } catch {
    throw new Error('Could not connect with the supplied database credentials');
  }
  try {
    await conn.query('SET SESSION TRANSACTION READ ONLY');
    const [rows, fields] = await conn.query(query);
    return {
      columns: fields?.map(f => f.name) || [],
      rows: Array.isArray(rows) ? rows.slice(0, 500) : rows, // cap at 500 rows
    };
  } finally {
    await conn.end().catch(() => {});
  }
}

module.exports = {
  createDatabase, dropDatabase, dropDbUser, listDatabases, listAllDatabases,
  getTables, runQuery, sanitise,
};
