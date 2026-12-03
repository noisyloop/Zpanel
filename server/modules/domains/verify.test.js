const os   = require('os');
const path = require('path');
const fs   = require('fs');

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'zpanel-verify-'));
process.env.DB_PATH = path.join(tmp, 'z.db');
delete process.env.DOMAIN_VERIFICATION;

const db     = require('../../db');
const verify = require('./verify');

afterAll(() => fs.rmSync(tmp, { recursive: true, force: true }));

let alice, bob;
beforeAll(() => {
  alice = db.prepare("INSERT INTO users (username, password) VALUES ('alice', 'x')").run().lastInsertRowid;
  bob   = db.prepare("INSERT INTO users (username, password) VALUES ('bob', 'x')").run().lastInsertRowid;
  db.prepare("INSERT INTO domains (user_id, domain, doc_root) VALUES (?, 'alice.test', '/x')").run(alice);
});

const user = (sub, role = 'user') => ({ sub, role });

test('verification is required by default for new names', () => {
  expect(verify.needsVerification(user(bob), 'bob.test')).toBe(true);
});

test("names under the user's own domain need no proof", () => {
  expect(verify.needsVerification(user(alice), 'blog.alice.test')).toBe(false);
});

test("names under another user's domain are refused outright", () => {
  expect(() => verify.needsVerification(user(bob), 'shop.alice.test')).toThrow('belongs to another account');
  expect(() => verify.needsVerification(user(bob), 'a.b.alice.test')).toThrow('belongs to another account');
});

test('admins are exempt', () => {
  expect(verify.needsVerification(user(99, 'admin'), 'anything.test')).toBe(false);
});

test('DOMAIN_VERIFICATION=off disables the proof but not the cross-tenant block', () => {
  process.env.DOMAIN_VERIFICATION = 'off';
  try {
    expect(verify.needsVerification(user(bob), 'bob.test')).toBe(false);
    expect(() => verify.needsVerification(user(bob), 'x.alice.test')).toThrow();
  } finally { delete process.env.DOMAIN_VERIFICATION; }
});

describe('claims', () => {
  test('two users can hold pending claims for the same name (no squatting)', () => {
    const a = verify.createClaim(alice, 'contested.test');
    const b = verify.createClaim(bob, 'contested.test');
    expect(a.txt_value).not.toBe(b.txt_value);
    expect(a.txt_name).toBe('_zpanel-challenge.contested.test');
  });

  test('a claim is only visible to its owner', () => {
    const c = verify.createClaim(bob, 'mine.test');
    expect(verify.getClaim(c.id, alice)).toBeUndefined();
    expect(verify.deleteClaim(c.id, alice)).toBe(false);
  });

  test('checkClaim matches only the exact token', async () => {
    const c = verify.getClaim(verify.createClaim(bob, 'proof.test').id, bob);
    verify.setResolver(async name => {
      expect(name).toBe('_zpanel-challenge.proof.test');
      return [['unrelated'], [c.token]];
    });
    expect((await verify.checkClaim(c)).ok).toBe(true);

    verify.setResolver(async () => [[c.token + 'x'], ['zpanel-verify=wrong']]);
    expect((await verify.checkClaim(c)).ok).toBe(false);

    verify.setResolver(async () => { throw Object.assign(new Error('nx'), { code: 'ENOTFOUND' }); });
    const r = await verify.checkClaim(c);
    expect(r.ok).toBe(false);
    expect(r.reason).toMatch(/ENOTFOUND/);
  });

  test('TXT split into multiple strings is joined before comparing', async () => {
    const c = verify.getClaim(verify.createClaim(bob, 'split.test').id, bob);
    verify.setResolver(async () => [[c.token.slice(0, 10), c.token.slice(10)]]);
    expect((await verify.checkClaim(c)).ok).toBe(true);
  });

  test('clearClaims drops every pending claim for the name', () => {
    verify.clearClaims('contested.test');
    expect(db.prepare("SELECT COUNT(*) n FROM domain_claims WHERE domain = 'contested.test'").get().n).toBe(0);
  });
});
