// Role lookup (lib/explain/directory.js) over a real LDAP connection to a
// small local server. Not a test against a real Active Directory.
const { describe, test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { startLdapServer } = require('./helpers/ldapServer');
const { createDirectory, loadDirectoryConfig, searchKey, commonName } = require('../src/lib/explain/directory');

const SID = 'S-1-5-21-1004336348-1177238915-682003330-1001';
const BIND = 'CN=reader,DC=corp,DC=example';
const alice = { dn: 'CN=Alice Khan,OU=Finance,DC=corp,DC=example', attributes: {
  displayName: ['Alice Khan'], title: ['Payroll Officer'], department: ['Finance'], manager: ['CN=Shah\\, Omar,OU=Finance,DC=corp,DC=example'],
  memberOf: ['CN=Finance Users,DC=corp,DC=example', 'CN=Domain Admins,CN=Users,DC=corp,DC=example'], userAccountControl: ['514'] } };
const bob = { dn: 'CN=Bob,DC=corp,DC=example', attributes: { cn: ['Bob'], userAccountControl: ['512'] } };

let ldap; let env; const logs = [];
const logger = { error: (m) => logs.push(m), log() {} };
const make = (o = {}, now) => createDirectory({ env: { ...env, ...o }, logger, ...(now && { now }) });

before(async () => {
  ldap = await startLdapServer({ bindDn: BIND, password: 'pw-Secret1', match: (attribute, value) => {
    if (attribute === 'objectSid') return value.toString('utf8') === SID ? [alice] : [];
    const v = value.toString().toLowerCase();
    if (v === 'alice' || v === 'alice@corp.example') return [alice];
    if (v === 'bob') return [bob];
    if (v === 'twin') return [bob, alice, bob];
    return [];
  } });
  env = { LDAP_URL: ldap.url, LDAP_BIND_DN: BIND, LDAP_BIND_PASSWORD: 'pw-Secret1', LDAP_BASE_DN: 'DC=corp,DC=example', LDAP_DOMAIN: 'CORP,corp.example', LDAP_ALLOW_INSECURE: 'true' };
});
after(() => ldap.close());

describe('directory lookup', () => {
  test('finds a person by SID and reads job, department, manager and groups', async () => {
    const r = await make().lookupUser('CORP\\alice', SID);
    assert.equal(ldap.seen.searches.at(-1).attribute, 'objectSid');
    assert.deepEqual(r, { status: 'found', profile: { display_name: 'Alice Khan', title: 'Payroll Officer', department: 'Finance', manager: 'Shah, Omar',
      groups: ['Finance Users', 'Domain Admins'], privileged: true, disabled: true } });
  });
  test('finds a person by account name or e-mail style name; missing fields stay empty', async () => {
    const d = make();
    assert.equal((await d.lookupUser('CORP\\Alice', null)).profile.title, 'Payroll Officer');
    assert.equal((await d.lookupUser('alice@corp.example', null)).status, 'found');
    assert.deepEqual((await d.lookupUser('CORP\\bob', null)).profile, { display_name: 'Bob', title: null, department: null, manager: null, groups: [], privileged: false, disabled: false });
  });
  test('a local account or another domain is never looked up by name', async () => {
    const before_ = ldap.seen.searches.length;
    const d = make();
    for (const name of ['WS-042\\alice', 'alice', 'OTHER\\alice', 'alice@other.example', '', null, 'NT AUTHORITY\\SYSTEM']) {
      // eslint-disable-next-line no-await-in-loop
      assert.equal((await d.lookupUser(name, null)).status, 'not_in_directory', String(name));
    }
    assert.equal((await d.lookupUser('NT AUTHORITY\\SYSTEM', 'S-1-5-18')).status, 'not_in_directory');
    assert.equal(ldap.seen.searches.length, before_);
  });
  test('an account name cannot change the search', async () => {
    assert.equal((await make().lookupUser('CORP\\*)(cn=*', null)).status, 'not_in_directory');
    assert.equal(ldap.seen.searches.at(-1).filterTag, 0xa3); // still one equality match
    assert.equal(ldap.seen.searches.at(-1).value.toString(), '*)(cn=*');
  });
  test('two matches are reported, not guessed', async () => {
    assert.equal((await make().lookupUser('CORP\\twin', null)).status, 'ambiguous');
  });
  test('results are remembered for ten minutes', async () => {
    let t = 0; const d = make({}, () => t);
    await d.lookupUser('CORP\\alice', null); const n = ldap.seen.searches.length;
    await d.lookupUser('CORP\\alice', null); assert.equal(ldap.seen.searches.length, n);
    t = 11 * 60000; await d.lookupUser('CORP\\alice', null); assert.equal(ldap.seen.searches.length, n + 1);
  });
  test('wrong password or no server: unavailable, and the log holds no secret', async () => {
    assert.equal((await make({ LDAP_BIND_PASSWORD: 'wrong-Pw9' }).lookupUser('CORP\\alice', null)).status, 'unavailable');
    assert.equal((await make({ LDAP_URL: 'ldap://127.0.0.1:1' }).lookupUser('CORP\\alice', null)).status, 'unavailable');
    assert.ok(logs.length >= 2);
    assert.doesNotMatch(logs.join('\n'), /wrong-Pw9|pw-Secret1|CN=reader|alice/i);
  });
  test('a server that never answers does not hang the explanation', { timeout: 15000 }, async () => {
    const mute = await startLdapServer({ silent: true });
    const r = await make({ LDAP_URL: mute.url }).lookupUser('CORP\\alice', null);
    await mute.close();
    assert.equal(r.status, 'unavailable');
  });
});

describe('directory settings', () => {
  test('off without LDAP_URL', async () => {
    assert.equal(loadDirectoryConfig({}), null);
    assert.deepEqual(await createDirectory({ env: {} }).lookupUser('CORP\\alice', SID), { status: 'not_configured' });
  });
  test('refuses an unencrypted connection, missing settings and bad values', () => {
    const e = (o) => loadDirectoryConfig({ ...env, LDAP_ALLOW_INSECURE: undefined, ...o });
    assert.match(e({}).error, /unencrypted/);
    assert.match(e({ LDAP_DOMAIN: '' }).error, /LDAP_DOMAIN/);
    assert.match(e({ LDAP_URL: 'http://x' }).error, /ldaps/);
    assert.match(e({ LDAP_URL: 'ldaps://dc', LDAP_USER_ATTRIBUTE: 'uid)(x' }).error, /attribute/);
    assert.match(e({ LDAP_URL: 'ldaps://dc', LDAP_CA_FILE: 'Z:/none.pem' }).error, /LDAP_CA_FILE/);
    assert.equal(e({ LDAP_URL: 'ldaps://dc' }).error, undefined);
    assert.equal(e({ LDAP_STARTTLS: 'true' }).config.startTls, true);
  });
  test('a directory without objectSid (OpenLDAP) is searched by name', () => {
    const c = { attribute: 'uid', domains: ['corp'] };
    assert.deepEqual(searchKey(c, 'CORP\\alice', SID), { attribute: 'uid', value: 'alice' });
    assert.equal(commonName('CN=Smith\\, Jane,OU=x'), 'Smith, Jane');
  });
});
