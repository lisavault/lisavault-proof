/**
 * The checks. Each one is a pure function over what was recorded, so it can be tested on
 * made-up traffic without a browser, and so anyone reading a report can see exactly what
 * was compared with what.
 *
 * Result statuses:
 *   pass  — the claim held
 *   fail  — the claim did not hold, OR the run saw too little to say (never a silent pass)
 *   warn  — the claim held, but something worth knowing was found
 *   skip  — could not be checked in this setting; the reason is given
 *   info  — a record, not a judgement (e.g. script fingerprints)
 */
import { ACCOUNT_KDF, DECLARED_THIRD_PARTIES, MIN_HSTS_SECONDS } from './published.mjs'
import { canaryNeedles, findNeedle, needlesFor, sha1Upper, sha256Hex } from './needles.mjs'
import { outbound, responseText } from './recorder.mjs'

const hostOf = (url) => { try { return new URL(url).host } catch { return '' } }
const isNetwork = (r) => /^https?:/.test(r.url ?? '')
const result = (id, title, status, summary, details = []) => ({ id, title, status, summary, details })
const where = (r) => `${r.method} ${r.url.split('?')[0]}`

function declaredFor(url) {
  let u
  try { u = new URL(url) } catch { return null }
  return DECLARED_THIRD_PARTIES.find((d) => (d.host instanceof RegExp ? d.host.test(u.host) : d.host === u.host) && d.path.test(u.pathname)) ?? null
}

const cipherWrites = (requests, api) =>
  requests.filter((r) => r.url?.startsWith(api) && /\/vault\/ciphers(\/[^/]+)?$/.test(r.url.split('?')[0]) && ['POST', 'PUT'].includes(r.method))

/** 1. Nothing typed into a vault item leaves the browser in a readable form. */
export function zeroKnowledge({ requests, canaries, api }) {
  const id = 'zero-knowledge'
  const title = 'Nothing typed into a vault item leaves the browser readable'
  const writes = cipherWrites(requests, api)
  if (writes.length < canaries.length) {
    return result(id, title, 'fail', `Inconclusive: expected ${canaries.length} item saves, saw ${writes.length}. A check that saw nothing cannot pass.`)
  }
  const needles = canaries.flatMap(canaryNeedles)
  const leaks = []
  for (const r of requests.filter(isNetwork)) {
    // A declared service that is told website addresses is reported under "declared
    // disclosures" — but everything ELSE in that request is still searched.
    const allowed = declaredFor(r.url)?.disclosesHost ? needles.filter((n) => n.field !== 'host') : needles
    const hit = findNeedle(outbound(r), allowed)
    if (hit) leaks.push(`${where(r)} carried the item's ${hit.field} as ${hit.form}`)
    if (r.url.startsWith(api)) {
      const back = findNeedle(responseText(r), needles)
      if (back) leaks.push(`${where(r)}: the SERVER answered with the item's ${back.field} as ${back.form}`)
    }
  }
  const searched = requests.filter(isNetwork).length
  return leaks.length
    ? result(id, title, 'fail', `${leaks.length} readable copies found.`, leaks)
    : result(id, title, 'pass', `Searched ${searched} requests (and every API response) for ${needles.length} forms of the ${canaries.length * 6} values typed in — name, username, password, notes, website, authenticator key. None found.`)
}

/** 2. Known disclosures: things that DO leave, that LisaVault says so in public. */
export function disclosures({ requests, canaries }) {
  const id = 'declared-disclosures'
  const title = 'Information that does leave, as LisaVault says it does'
  const hostNeedles = canaries.flatMap((c) => needlesFor(c.host).map((n) => ({ ...n, field: 'host' })))
  const seen = new Map()
  for (const r of requests.filter(isNetwork)) {
    const d = declaredFor(r.url)
    if (!d) continue
    const name = hostOf(r.url)
    const entry = seen.get(name) ?? { d, name, count: 0, hosts: false }
    entry.count++
    if (d.disclosesHost && findNeedle(r.url, hostNeedles)) entry.hosts = true
    seen.set(name, entry)
  }
  if (!seen.size) return result(id, title, 'pass', 'No declared third party was contacted in this run.')
  const details = [...seen.values()].map((e) => `${e.name} (${e.count} requests) learns ${e.d.learns}${e.hosts ? ' — observed: a saved website address was sent' : ''}`)
  return result(id, title, 'warn', 'These leave the device by design and are stated publicly. They are not encryption failures, but a stricter design would remove them.', details)
}

/** 3. The master password never leaves — raw, encoded or hashed. */
export function masterPassword({ requests, masterPassword: pw }) {
  const id = 'master-password'
  const title = 'The master password never leaves the browser'
  const needles = needlesFor(pw, { hashes: true })
  const leaks = requests
    .filter(isNetwork)
    .map((r) => [r, findNeedle(outbound(r), needles)])
    .filter(([, hit]) => hit)
    .map(([r, hit]) => `${where(r)} carried it as ${hit.form}`)
  const login = requests.find((r) => /\/auth\/login$/.test(r.url?.split('?')[0] ?? '') && r.method === 'POST')
  if (!login) return result(id, title, 'fail', 'Inconclusive: no sign-in request was recorded.')
  return leaks.length
    ? result(id, title, 'fail', 'The master password left the browser.', leaks)
    : result(id, title, 'pass', `Looked for ${needles.length} forms (plain, URL-encoded, hex, base64, MD5, SHA-1, SHA-256, SHA-512) in every request, including the sign-in itself. None found.`)
}

/** 4. The server states the published KDF. */
export function kdf({ requests }) {
  const id = 'kdf'
  const title = 'The key-derivation settings are the published ones'
  const pre = requests.find((r) => /\/auth\/prelogin$/.test(r.url?.split('?')[0] ?? '') && r.method === 'POST' && r.responseBody)
  if (!pre) return result(id, title, 'fail', 'Inconclusive: no prelogin answer was recorded.')
  let got
  try { got = JSON.parse(responseText(pre)).kdf } catch { /* below */ }
  const want = ACCOUNT_KDF
  const same = got && ['type', 'iterations', 'memory', 'parallelism'].every((k) => got[k] === want[k])
  const show = (k) => `${k.type} · ${k.iterations} passes · ${k.memory / 1024} MiB · ${k.parallelism} lanes`
  return same
    ? result(id, title, 'pass', `Server stated ${show(got)}, as published.`)
    : result(id, title, 'fail', `Server stated ${got ? JSON.stringify(got) : 'nothing readable'}; published is ${show(want)}.`)
}

/** 5. A hostile server cannot talk the app into a weak KDF. */
export function downgrade({ downgrade: runs }) {
  const id = 'kdf-downgrade'
  const title = 'A hostile server cannot weaken how the password is protected'
  if (!runs?.length) return result(id, title, 'skip', 'Not run (--skip-downgrade).')
  const bad = runs.filter((r) => r.loginAttempted || !r.preloginServed)
  const details = runs.map((r) =>
    !r.preloginServed
      ? `${r.label}: inconclusive — the fake answer was never requested`
      : r.loginAttempted
        ? `${r.label}: the app SENT a sign-in derived under the weak settings`
        : `${r.label}: refused before deriving anything${r.message ? ` ("${r.message}")` : ''}`,
  )
  return bad.length
    ? result(id, title, 'fail', 'The app accepted weakened settings, or the test did not run.', details)
    : result(id, title, 'pass', `The sign-in answer was replaced with ${runs.length} weakened settings; each time the app stopped and sent nothing derived from the password.`, details)
}

/** 6. The breach check is k-anonymous. */
export function breachCheck({ requests, canaries, api }) {
  const id = 'breach-check'
  const title = 'The breach check sends 5 characters of a hash, never the password or full hash'
  const lookups = requests.filter((r) =>
    /^https:\/\/api\.pwnedpasswords\.com\/range\//.test(r.url ?? '') || (r.url?.startsWith(api) && /\/vault\/hibp\//.test(r.url)))
  if (!lookups.length) return result(id, title, 'skip', 'No breach lookup happened in this run.')
  const full = canaries.map((c) => sha1Upper(c.password))
  const problems = []
  for (const r of lookups) {
    const prefix = r.url.split('/').pop().split('?')[0]
    if (!/^[0-9A-F]{5}$/i.test(prefix)) problems.push(`${where(r)}: sent "${prefix}", not a 5-character prefix`)
    for (const h of full) if (outbound(r).toUpperCase().includes(h)) problems.push(`${where(r)}: carried a full SHA-1 hash`)
  }
  const ours = full.map((h) => h.slice(0, 5))
  const matched = lookups.filter((r) => ours.some((p) => r.url.toUpperCase().includes(`/${p}`))).length
  return problems.length
    ? result(id, title, 'fail', 'The breach check sent more than it should.', problems)
    : result(id, title, 'pass', `${lookups.length} lookups, each a 5-character prefix (${matched} matched the test passwords). No full hash sent.`)
}

/** 7. What is stored is well-formed ciphertext with unique IVs. */
export function ciphertext({ requests, api }) {
  const id = 'ciphertext'
  const title = 'Saved items are AES-GCM ciphertext with a fresh IV each time'
  const writes = cipherWrites(requests, api)
  if (!writes.length) return result(id, title, 'fail', 'Inconclusive: no item was saved.')
  const values = []
  const problems = []
  for (const r of writes) {
    let body
    try { body = JSON.parse(r.postData ?? '') } catch { problems.push(`${where(r)}: body is not JSON`); continue }
    if (typeof body.data !== 'string' || !body.data.startsWith('v1.')) problems.push(`${where(r)}: "data" is not an encrypted string`)
    const walk = (v) => {
      if (typeof v === 'string' && /^v1\./.test(v)) values.push(v)
      else if (v && typeof v === 'object') Object.values(v).forEach(walk)
    }
    walk(body)
  }
  const ivs = new Map()
  for (const v of values) {
    const m = /^v1\.([A-Za-z0-9+/=]+)\.([A-Za-z0-9+/=]+)$/.exec(v)
    if (!m) { problems.push('a value starting "v1." is malformed'); continue }
    const iv = Buffer.from(m[1], 'base64')
    if (iv.length !== 12) problems.push(`an IV is ${iv.length} bytes, expected 12`)
    if (Buffer.from(m[2], 'base64').length < 16) problems.push('a ciphertext is shorter than its 16-byte GCM tag')
    ivs.set(m[1], (ivs.get(m[1]) ?? 0) + 1)
  }
  const reused = [...ivs.values()].filter((n) => n > 1).length
  if (reused) problems.push(`${reused} IV(s) used more than once — with AES-GCM that is a serious break`)
  return problems.length
    ? result(id, title, 'fail', 'Problems in what was stored.', problems)
    : result(id, title, 'pass', `${writes.length} saves, ${values.length} encrypted values, all "v1.<12-byte IV>.<ciphertext>", no IV repeated.`)
}

/** 8. Every host the app contacted, sorted into ours / declared / undeclared. */
export function thirdParties({ requests, site, api }) {
  const id = 'third-parties'
  const title = 'Every server the web vault talked to'
  const own = new Set([hostOf(site), hostOf(api)])
  const counts = new Map()
  for (const r of requests.filter(isNetwork)) {
    const h = hostOf(r.url)
    const kind = own.has(h) ? 'LisaVault' : declaredFor(r.url) ? 'declared' : 'UNDECLARED'
    const k = `${h}|${kind}`
    counts.set(k, (counts.get(k) ?? 0) + 1)
  }
  const details = [...counts].map(([k, n]) => { const [h, kind] = k.split('|'); return `${h} — ${kind}, ${n} requests` })
  const undeclared = details.filter((d) => d.includes('UNDECLARED'))
  return undeclared.length
    ? result(id, title, 'warn', `${undeclared.length} server(s) not in LisaVault's published list.`, details)
    : result(id, title, 'pass', `${counts.size} servers, all LisaVault's own or publicly declared.`, details)
}

/** 9. Security headers on the site itself. */
export function headers({ site, siteHeaders }) {
  const id = 'security-headers'
  const title = 'The site sends protective security headers'
  if (!site.startsWith('https:')) return result(id, title, 'skip', 'Only checked over HTTPS — headers are set by the host, and a local test server has none.')
  if (!siteHeaders) return result(id, title, 'fail', 'Could not fetch the site to read its headers.')
  const h = Object.fromEntries(Object.entries(siteHeaders).map(([k, v]) => [k.toLowerCase(), v]))
  const csp = h['content-security-policy'] ?? ''
  const directive = (name) => (csp.split(';').map((s) => s.trim()).find((s) => s.startsWith(`${name} `)) ?? '')
  const scriptSrc = directive('script-src') || directive('default-src')
  const hsts = /max-age=(\d+)/.exec(h['strict-transport-security'] ?? '')
  const rules = [
    ['Content-Security-Policy is set', !!csp],
    ['scripts cannot be injected inline (no \'unsafe-inline\' in script-src)', !!scriptSrc && !scriptSrc.includes("'unsafe-inline'")],
    ['no eval of strings (no \'unsafe-eval\' in script-src)', !!scriptSrc && !scriptSrc.includes("'unsafe-eval'")],
    ['plugins blocked (object-src \'none\')', directive('object-src').includes("'none'")],
    ['cannot be framed by another site', directive('frame-ancestors').includes("'none'") || /deny/i.test(h['x-frame-options'] ?? '')],
    [`HTTPS enforced for at least a year (HSTS)`, !!hsts && Number(hsts[1]) >= MIN_HSTS_SECONDS],
    ['content types are not guessed (nosniff)', /nosniff/i.test(h['x-content-type-options'] ?? '')],
    ['addresses are not leaked to other sites (Referrer-Policy)', /no-referrer|same-origin|strict-origin/i.test(h['referrer-policy'] ?? '')],
  ]
  const details = rules.map(([label, ok]) => `${ok ? '✓' : '✗'} ${label}`)
  const failed = rules.filter(([, ok]) => !ok).length
  return failed
    ? result(id, title, 'fail', `${failed} of ${rules.length} missing.`, details)
    : result(id, title, 'pass', `All ${rules.length} present.`, details)
}

/** 10. A fingerprint of the code that was actually served, for comparing with published source. */
export function fingerprint({ requests, site }) {
  const origin = new URL(site).origin
  const served = requests.filter((r) => r.url?.startsWith(origin) && ['Script', 'Document'].includes(r.resourceType) && r.responseBody != null)
  const files = [...new Map(served.map((r) => [r.url.split('?')[0], r])).values()]
    .map((r) => `${r.url.split('?')[0].replace(origin, '') || '/'}  sha256:${sha256Hex(Buffer.isBuffer(r.responseBody) ? r.responseBody : Buffer.from(r.responseBody))}`)
    .sort()
  return result('code-fingerprint', 'Fingerprints of the code the site served', 'info',
    `${files.length} files. Anyone can compare these with a build of the published source.`, files)
}

export const ALL_CHECKS = [zeroKnowledge, masterPassword, kdf, downgrade, ciphertext, breachCheck, disclosures, thirdParties, headers, fingerprint]

export const runChecks = (ctx) => ALL_CHECKS.map((check) => {
  try { return check(ctx) } catch (err) { return result(check.name, check.name, 'fail', `The check itself crashed: ${err.message}`) }
})
