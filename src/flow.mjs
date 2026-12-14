/**
 * Drives the real web vault the way a person would: sign in, add items, open the password
 * health page. Everything is done through the visible UI — no hooks into the app, no
 * private API — so what is recorded is what a user's browser really sends.
 */
import { Recorder } from './recorder.mjs'

const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

async function clickButton(page, text, { timeout = 15000 } = {}) {
  const deadline = Date.now() + timeout
  while (Date.now() < deadline) {
    const clicked = await page.evaluate((label) => {
      const buttons = [...document.querySelectorAll('button')].filter((b) => b.offsetParent !== null && !b.disabled)
      const b = buttons.find((x) => x.textContent.trim() === label) ?? buttons.find((x) => x.getAttribute('aria-label') === label)
      if (b) { b.click(); return true }
      return false
    }, text)
    if (clicked) return
    await sleep(250)
  }
  throw new Error(`Button "${text}" not found on ${page.url()}`)
}

async function typeInto(page, selector, value) {
  await page.waitForSelector(selector, { visible: true, timeout: 15000 })
  await page.click(selector, { clickCount: 3 })
  await page.type(selector, value, { delay: 2 })
}

/** Visible error / alert text, for the report. */
const visibleMessage = (page) =>
  page.evaluate(() => {
    const el = [...document.querySelectorAll('[role="alert"], [data-sonner-toast], .text-danger')].find((e) => e.textContent.trim())
    return el ? el.textContent.trim().slice(0, 160) : ''
  })

async function signIn(page, site, email, password) {
  await page.goto(new URL('/login', site).href, { waitUntil: 'networkidle2' })
  await typeInto(page, '#email', email)
  await typeInto(page, '#master-password', password)
  await clickButton(page, 'Unlock vault')
}

/**
 * The main run: sign in, plant every canary set as a login item, visit the health page,
 * then wait for traffic to settle. Returns the ids of the items it created (for cleanup)
 * and the access token the app itself used (read from its own recorded requests).
 */
export async function plantAndRecord({ browser, site, api, email, password, canaries, log, selfTest = false }) {
  const context = await browser.createBrowserContext()
  const page = await context.newPage()
  const recorder = new Recorder()
  await recorder.attach(page)

  log('signing in through the web vault…')
  await signIn(page, site, email, password)
  try {
    await page.waitForFunction(() => location.pathname.startsWith('/vault'), { timeout: 90000 })
  } catch {
    throw new Error(`Sign-in did not reach the vault. The page said: "${await visibleMessage(page)}". Use a test account without two-step sign-in.`)
  }
  await sleep(1500)
  await page.keyboard.press('Escape') // close any welcome / tour overlay

  const created = []
  for (const c of canaries) {
    log(`adding item ${c.label} through the item editor…`)
    await clickButton(page, 'New')
    await typeInto(page, '#item-name', c.name)
    await typeInto(page, '#item-username', c.username)
    await typeInto(page, '#item-password', c.password)
    await typeInto(page, '#item-totp', c.totp)
    await typeInto(page, 'input[placeholder="https://example.com"]', c.url)
    await typeInto(page, '#item-notes', c.notes)
    const saved = page.waitForResponse((r) => r.url().startsWith(api) && /\/vault\/ciphers$/.test(r.url().split('?')[0]) && r.request().method() === 'POST', { timeout: 30000 })
    await clickButton(page, 'Save item')
    const res = await saved
    if (!res.ok()) throw new Error(`Saving item ${c.label} failed with HTTP ${res.status()}`)
    const body = await res.json().catch(() => ({}))
    if (body?.cipher?.id) created.push(body.cipher.id)
    await sleep(800)
  }

  if (selfTest) {
    // A deliberate leak from inside the page, the way a compromised or careless app would
    // do it: a password hidden in base64 inside a JSON body. The run MUST turn red.
    log('SELF-TEST: leaking a test password from inside the page on purpose…')
    await page.evaluate((secret, target) => {
      const body = JSON.stringify({ blob: btoa(JSON.stringify({ p: secret })) })
      return fetch(target, { method: 'POST', body, headers: { 'Content-Type': 'text/plain' } }).catch(() => {})
    }, canaries[0].password, new URL('proof-self-test', api).href)
    await sleep(1000)
  }

  log('opening password health (runs the breach check)…')
  // Wait for the health scan to reach the breach service rather than a fixed pause — on a
  // real deployment the page can take longer than a local one. Not finding it is not fatal:
  // the breach check then reports "skipped", never "passed".
  const lookup = page
    .waitForRequest((r) => /api\.pwnedpasswords\.com\/range\/|\/vault\/hibp\//.test(r.url()), { timeout: 20000 })
    .catch(() => null)
  await page.goto(new URL('/vault/security', site).href, { waitUntil: 'networkidle2' })
  if (!(await lookup)) log('no breach lookup seen within 20 s')
  await sleep(3000)
  log('back to the vault list (loads website icons)…')
  await page.goto(new URL('/vault', site).href, { waitUntil: 'networkidle2' })
  await sleep(4000)
  await recorder.settle()

  const token = recorder.requests
    .filter((r) => r.url?.startsWith(api))
    .map((r) => r.headers?.Authorization ?? r.headers?.authorization)
    .filter(Boolean)
    .pop()

  await context.close()
  return { requests: recorder.requests, created, token }
}

/**
 * The hostile-server test. A fresh browser profile signs in, but the answer to "which
 * settings protect this account?" is replaced with weak ones before the app sees it. A
 * safe app stops; an unsafe one derives under the weak settings and sends the result.
 */
export async function tryDowngrade({ browser, site, email, password, scenario, log }) {
  log(`hostile server: answering sign-in with ${scenario.label}…`)
  const context = await browser.createBrowserContext()
  const page = await context.newPage()
  const recorder = new Recorder()
  await recorder.attach(page)
  let preloginServed = false

  await page.setRequestInterception(true)
  page.on('request', (req) => {
    if (!/\/auth\/prelogin$/.test(req.url().split('?')[0])) return req.continue()
    // Answer for whatever origin the page really runs on (a site may redirect, e.g. to www.).
    const origin = req.headers().origin ?? new URL(site).origin
    const cors = {
      'Access-Control-Allow-Origin': origin,
      'Access-Control-Allow-Credentials': 'true',
      'Access-Control-Allow-Headers': req.headers()['access-control-request-headers'] ?? 'content-type, authorization',
      'Access-Control-Allow-Methods': 'POST, OPTIONS',
    }
    if (req.method() === 'OPTIONS') return req.respond({ status: 204, headers: cors })
    preloginServed = true
    return req.respond({ status: 200, contentType: 'application/json', headers: cors, body: JSON.stringify({ kdf: scenario.kdf }) })
  })

  await signIn(page, site, email, password)
  await sleep(10000)
  await recorder.settle()
  const loginAttempted = recorder.requests.some((r) => /\/auth\/login$/.test(r.url?.split('?')[0] ?? '') && r.method === 'POST')
  const message = await visibleMessage(page)
  await context.close()
  return { label: scenario.label, preloginServed, loginAttempted, message }
}

export const DOWNGRADE_SCENARIOS = [
  { label: 'PBKDF2 with 1 iteration', kdf: { type: 'pbkdf2', iterations: 1, memory: 0, parallelism: 0 } },
  { label: 'Argon2id with 1 MiB and 1 pass', kdf: { type: 'argon2id', iterations: 1, memory: 1024, parallelism: 1 } },
]

/** Remove what the run added: move each item to the trash, then delete it for good. */
export async function cleanUp({ api, token, created, log }) {
  if (!created.length) return { removed: 0 }
  if (!token) return { removed: 0, error: 'no access token was recorded, so the test items were left in the vault' }
  let removed = 0
  for (const id of created) {
    const headers = { Authorization: token }
    await fetch(new URL(`vault/ciphers/${id}`, api), { method: 'DELETE', headers }).catch(() => {})
    const res = await fetch(new URL(`vault/ciphers/${id}/permanent`, api), { method: 'DELETE', headers }).catch(() => null)
    if (res?.ok) removed++
  }
  log(`removed ${removed} of ${created.length} test items`)
  return { removed }
}
