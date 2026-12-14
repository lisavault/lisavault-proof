/**
 * Each check is tested on made-up traffic in BOTH directions: clean traffic passes, and a
 * planted leak is caught. A checker only ever shown clean traffic proves nothing — it
 * might pass everything.
 */
import { createHash, randomBytes } from 'node:crypto'
import { test } from 'node:test'
import assert from 'node:assert/strict'

import * as C from './checks.mjs'
import { base64Fragments, makeCanaries, sha1Upper } from './needles.mjs'

const site = 'https://lisavault.com'
const api = 'https://trakkzy.com/api/v1/bitsaver/'
const PW = 'correct horse battery staple 42'
const enc = () => `v1.${randomBytes(12).toString('base64')}.${randomBytes(48).toString('base64')}`
const canaries = [makeCanaries('A'), makeCanaries('B')]

function cleanTraffic() {
  return [
    { url: `${api}auth/prelogin`, method: 'POST', postData: '{"email":"t@x.com"}', responseBody: JSON.stringify({ kdf: { type: 'argon2id', iterations: 3, memory: 65536, parallelism: 4 } }), resourceType: 'Fetch' },
    { url: `${api}auth/login`, method: 'POST', postData: JSON.stringify({ email: 't@x.com', authHash: randomBytes(32).toString('base64') }), resourceType: 'Fetch' },
    ...canaries.map(() => ({ url: `${api}vault/ciphers`, method: 'POST', postData: JSON.stringify({ type: 1, data: enc() }), responseBody: '{"cipher":{"id":"1"}}', resourceType: 'Fetch' })),
    { url: `https://api.pwnedpasswords.com/range/${sha1Upper(canaries[0].password).slice(0, 5)}`, method: 'GET', resourceType: 'Fetch' },
    { url: `${site}/assets/index.js`, method: 'GET', resourceType: 'Script', responseBody: 'console.log(1)' },
  ]
}
const ctx = (requests, extra = {}) => ({ requests, canaries, masterPassword: PW, site, api, downgrade: [], siteHeaders: null, ...extra })
const status = (check, requests, extra) => check(ctx(requests, extra)).status

test('clean traffic passes the leak checks', () => {
  const t = cleanTraffic()
  for (const check of [C.zeroKnowledge, C.masterPassword, C.kdf, C.ciphertext, C.breachCheck]) {
    assert.equal(status(check, t), 'pass', check.name)
  }
})

test('zero-knowledge catches a password sent in plain text, base64 and URL-encoded', () => {
  const pw = canaries[1].password
  for (const body of [pw, Buffer.from(`{"x":"${pw}"}`).toString('base64'), encodeURIComponent(pw)]) {
    const t = cleanTraffic()
    t.push({ url: `${api}telemetry`, method: 'POST', postData: body })
    assert.equal(status(C.zeroKnowledge, t), 'fail', body)
  }
})

test('zero-knowledge catches a note sent to an undeclared third party in a query string', () => {
  const t = cleanTraffic()
  t.push({ url: `https://analytics.example/collect?n=${encodeURIComponent(canaries[0].notes)}`, method: 'GET' })
  assert.equal(status(C.zeroKnowledge, t), 'fail')
})

test('zero-knowledge catches a hashed item password (unsalted SHA-256)', () => {
  const t = cleanTraffic()
  t.push({ url: `${api}x`, method: 'POST', postData: createHash('sha256').update(canaries[0].password).digest('hex') })
  assert.equal(status(C.zeroKnowledge, t), 'fail')
})

test('zero-knowledge catches the server echoing plaintext back', () => {
  const t = cleanTraffic()
  t[2].responseBody = JSON.stringify({ name: canaries[0].name })
  assert.equal(status(C.zeroKnowledge, t), 'fail')
})

test('the breach check is reported as a declared disclosure', () => {
  const r = C.disclosures(ctx(cleanTraffic()))
  assert.equal(r.status, 'warn')
  assert.match(r.details.join(), /api\.pwnedpasswords\.com/)
})

test('zero-knowledge refuses to pass when no item was saved', () => {
  const t = cleanTraffic().filter((r) => !r.url.endsWith('vault/ciphers'))
  const r = C.zeroKnowledge(ctx(t))
  assert.equal(r.status, 'fail')
  assert.match(r.summary, /Inconclusive/)
})

test('master password: caught raw, as SHA-256, as base64; absent sign-in is inconclusive', () => {
  for (const form of [PW, createHash('sha256').update(PW).digest('hex'), Buffer.from(PW).toString('base64')]) {
    const t = cleanTraffic()
    t[1].postData = JSON.stringify({ email: 't@x.com', authHash: form })
    assert.equal(status(C.masterPassword, t), 'fail', form)
  }
  assert.equal(status(C.masterPassword, cleanTraffic().filter((r) => !r.url.endsWith('auth/login'))), 'fail')
})

test('kdf: a weaker stated KDF fails', () => {
  const t = cleanTraffic()
  t[0].responseBody = JSON.stringify({ kdf: { type: 'pbkdf2', iterations: 600000, memory: 0, parallelism: 0 } })
  assert.equal(status(C.kdf, t), 'fail')
})

test('downgrade: a sign-in sent under weak settings fails; a never-served fake is inconclusive', () => {
  const ok = { label: 'x', preloginServed: true, loginAttempted: false }
  assert.equal(status(C.downgrade, [], { downgrade: [ok] }), 'pass')
  assert.equal(status(C.downgrade, [], { downgrade: [{ ...ok, loginAttempted: true }] }), 'fail')
  assert.equal(status(C.downgrade, [], { downgrade: [{ ...ok, preloginServed: false }] }), 'fail')
})

test('ciphertext: a reused IV and a plaintext data field both fail', () => {
  const t = cleanTraffic()
  const iv = randomBytes(12).toString('base64')
  t[2].postData = JSON.stringify({ data: `v1.${iv}.${randomBytes(40).toString('base64')}` })
  t[3].postData = JSON.stringify({ data: `v1.${iv}.${randomBytes(40).toString('base64')}` })
  assert.equal(status(C.ciphertext, t), 'fail')
  const u = cleanTraffic()
  u[2].postData = JSON.stringify({ data: '{"name":"bank"}' })
  assert.equal(status(C.ciphertext, u), 'fail')
})

test('breach check: a 6-character prefix or a full hash fails', () => {
  const t = cleanTraffic()
  t.push({ url: 'https://api.pwnedpasswords.com/range/ABCDEF', method: 'GET' })
  assert.equal(status(C.breachCheck, t), 'fail')
  const u = cleanTraffic()
  u.push({ url: `https://api.pwnedpasswords.com/range/${sha1Upper(canaries[0].password)}`, method: 'GET' })
  assert.equal(status(C.breachCheck, u), 'fail')
})

test('third parties: an unknown host is flagged', () => {
  const t = cleanTraffic()
  assert.equal(status(C.thirdParties, t), 'pass')
  t.push({ url: 'https://cdn.tracker.example/p.gif', method: 'GET' })
  assert.equal(status(C.thirdParties, t), 'warn')
})

test('headers: skipped over http, checked over https', () => {
  assert.equal(status(C.headers, [], { site: 'http://localhost:5580' }), 'skip')
  const good = {
    'content-security-policy': "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; object-src 'none'; frame-ancestors 'none'",
    'strict-transport-security': 'max-age=63072000; includeSubDomains',
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
  }
  assert.equal(status(C.headers, [], { siteHeaders: good }), 'pass')
  assert.equal(status(C.headers, [], { siteHeaders: { ...good, 'content-security-policy': "script-src 'self' 'unsafe-inline'" } }), 'fail')
})

test('base64 fragments are found whatever the alignment', () => {
  const secret = 'lvp0123456789abcdef'
  for (const prefix of ['', 'x', 'xy', 'xyz', '{"a":"']) {
    const b64 = Buffer.from(prefix + secret + '"}').toString('base64')
    assert.ok(base64Fragments(secret).some((f) => b64.includes(f)), prefix)
  }
})

test('a website icon fetched from Google (or its gstatic redirect) is a leak again', () => {
  for (const url of [
    `https://www.google.com/s2/favicons?domain=${canaries[0].host}&sz=64`,
    `https://t2.gstatic.com/faviconV2?client=SOCIAL&url=http://${canaries[0].host}&size=64`,
  ]) {
    const t = cleanTraffic()
    t.push({ url, method: 'GET', resourceType: 'Image' })
    assert.equal(status(C.zeroKnowledge, t), 'fail', url)
    assert.equal(status(C.thirdParties, t), 'warn', url)
  }
})
