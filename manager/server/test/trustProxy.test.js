// A client must not be able to choose its own address with X-Forwarded-For:
// the registration limit counts attempts per address.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const express = require('express');
const { getClientIp, trustProxySetting } = require('../src/lib/ip');

function clientIp(setting, remoteAddress, forwardedFor) {
  const app = express();
  app.set('trust proxy', trustProxySetting(setting));
  const req = Object.create(app.request, {
    app: { value: app }, headers: { value: { 'x-forwarded-for': forwardedFor } }, connection: { value: { remoteAddress } }, socket: { value: { remoteAddress } },
  });
  return getClientIp(req);
}

test('by default only a proxy on this machine is believed', () => {
  assert.equal(clientIp(undefined, '192.0.2.10', '1.2.3.4'), '192.0.2.10');
  assert.equal(clientIp('', '::ffff:192.0.2.10', '1.2.3.4'), '192.0.2.10');
  assert.equal(clientIp(undefined, '127.0.0.1', '192.0.2.10'), '192.0.2.10');
  assert.equal(clientIp(undefined, '::1', '192.0.2.10'), '192.0.2.10');
  // a client behind that proxy cannot prepend a made-up address
  assert.equal(clientIp(undefined, '127.0.0.1', '1.2.3.4, 192.0.2.10'), '192.0.2.10');
});

test('TRUST_PROXY names another proxy, or a number of hops', () => {
  assert.equal(clientIp('10.0.0.5', '10.0.0.5', '192.0.2.10'), '192.0.2.10');
  assert.equal(clientIp('10.0.0.5', '10.0.0.6', '192.0.2.10'), '10.0.0.6');
  assert.equal(clientIp('1', '10.0.0.6', '192.0.2.10'), '192.0.2.10');
});
