const { test, describe } = require('node:test');
const assert = require('node:assert/strict');
const {
  startUebaPersistenceSweeper,
  sweepUebaPersistence,
  readSweeperSettings,
} = require('../src/lib/uebaPersistenceSweeper');

// Minimal client: lists no open episodes.
function emptyClient() {
  const calls = [];
  const b = {
    select: () => b, in: () => b, order: () => b, limit: () => b,
    then: (resolve, reject) => Promise.resolve({ data: [], error: null }).then(resolve, reject),
  };
  return { calls, from: (t) => (calls.push(t), b), rpc: async () => ({ data: null, error: null }) };
}

describe('sweeper settings', () => {
  test('off by default', () => {
    assert.equal(readSweeperSettings({}).enabled, false);
    assert.equal(readSweeperSettings({ UEBA_PERSISTENCE_SWEEPER_ENABLED: 'false' }).enabled, false);
  });

  test('reads enabled, interval and batch', () => {
    const s = readSweeperSettings({
      UEBA_PERSISTENCE_SWEEPER_ENABLED: 'true',
      UEBA_PERSISTENCE_SWEEP_INTERVAL_SECONDS: '60',
      UEBA_PERSISTENCE_SWEEP_BATCH: '50',
    });
    assert.deepEqual(s, { enabled: true, intervalSeconds: 60, batch: 50 });
    assert.deepEqual(readSweeperSettings({}), { enabled: false, intervalSeconds: 300, batch: 200 });
  });

  test('invalid values throw', () => {
    assert.throws(() => readSweeperSettings({ UEBA_PERSISTENCE_SWEEP_INTERVAL_SECONDS: '5' }), /INTERVAL/);
    assert.throws(() => readSweeperSettings({ UEBA_PERSISTENCE_SWEEP_INTERVAL_SECONDS: 'x' }), /INTERVAL/);
    assert.throws(() => readSweeperSettings({ UEBA_PERSISTENCE_SWEEP_BATCH: '0' }), /BATCH/);
    assert.throws(() => readSweeperSettings({ UEBA_PERSISTENCE_SWEEP_BATCH: '2000' }), /BATCH/);
  });
});

describe('sweeper', () => {
  test('does nothing and returns null when disabled', () => {
    const client = emptyClient();
    assert.equal(startUebaPersistenceSweeper(client, {}), null);
    assert.deepEqual(client.calls, []);
  });

  test('when enabled it runs once immediately and returns an unref-able interval', async () => {
    const client = emptyClient();
    const handle = startUebaPersistenceSweeper(client, {
      UEBA_PERSISTENCE_SWEEPER_ENABLED: 'true',
      UEBA_PERSISTENCE_SWEEP_INTERVAL_SECONDS: '3600',
    });
    try {
      assert.ok(handle);
      await new Promise((r) => setImmediate(r));
      assert.deepEqual(client.calls, ['ueba_persistent_anomalies']);
    } finally {
      clearInterval(handle);
    }
  });

  test('invalid rule configuration fails loudly at start', () => {
    assert.throws(
      () => startUebaPersistenceSweeper(emptyClient(), { UEBA_PERSISTENCE_SWEEPER_ENABLED: 'true', UEBA_PERSISTENCE_MIN_ANOMALIES: '1' }),
      /minAnomalies/,
    );
  });

  test('one run never throws, even when the client does', async () => {
    const original = console.error;
    const logged = [];
    console.error = (...a) => logged.push(a.join(' '));
    try {
      const boom = { from() { throw new Error('connection lost'); }, rpc: async () => ({}) };
      assert.equal(await sweepUebaPersistence(boom, {}), null);
      assert.match(logged.join('\n'), /connection lost/);
    } finally {
      console.error = original;
    }
  });
});
