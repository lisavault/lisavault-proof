#!/usr/bin/env node
/**
 * LisaVault Proof — check LisaVault's security claims from the outside.
 *
 *   LV_PROOF_EMAIL=you+proof@example.com LV_PROOF_PASSWORD='…' \
 *     node src/cli.mjs --site https://lisavault.com --api https://trakkzy.com/api/v1/bitsaver/ --yes
 *
 * Use a TEST account, not the one holding your real passwords. Proof adds two clearly
 * named test items to it and removes them at the end.
 *
 * The password is read from the environment, never a flag, so it does not land in your
 * shell history. It is never written to the report.
 */
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import puppeteer from 'puppeteer-core'

import { runChecks } from './checks.mjs'
import { cleanUp, DOWNGRADE_SCENARIOS, plantAndRecord, tryDowngrade } from './flow.mjs'
import { makeCanaries } from './needles.mjs'
import { LIMITS, maskEmail, toMarkdown, verdict } from './report.mjs'

const args = process.argv.slice(2)
const arg = (name, fallback) => {
  const i = args.indexOf(`--${name}`)
  return i >= 0 ? args[i + 1] : fallback
}
const flag = (name) => args.includes(`--${name}`)
const log = (msg) => console.log(`  · ${msg}`)

const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'))
const requestedSite = arg('site', 'https://lisavault.com')
let site = requestedSite
const api = arg('api', 'https://trakkzy.com/api/v1/bitsaver/')
const out = arg('out', 'proof-results')
const email = process.env.LV_PROOF_EMAIL
const password = process.env.LV_PROOF_PASSWORD

function findChrome() {
  if (process.env.CHROME) return process.env.CHROME
  const cache = join(homedir(), '.cache', 'puppeteer', 'chrome')
  const cached = existsSync(cache)
    ? readdirSync(cache).sort().reverse().flatMap((v) => [
        join(cache, v, 'chrome-mac-arm64', 'Google Chrome for Testing.app', 'Contents', 'MacOS', 'Google Chrome for Testing'),
        join(cache, v, 'chrome-mac-x64', 'Google Chrome for Testing.app', 'Contents', 'MacOS', 'Google Chrome for Testing'),
        join(cache, v, 'chrome-linux64', 'chrome'),
      ])
    : []
  const system = ['/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', '/usr/bin/google-chrome', '/usr/bin/chromium', '/usr/bin/chromium-browser']
  const found = [...cached, ...system].find(existsSync)
  if (!found) throw new Error('Chrome not found. Install it, or run: npx puppeteer browsers install chrome  (or set CHROME=<path>)')
  return found
}

async function main() {
  if (!email || !password) {
    console.error('Set LV_PROOF_EMAIL and LV_PROOF_PASSWORD (a TEST account) in the environment.')
    process.exit(2)
  }
  const local = /^http:\/\/(localhost|127\.0\.0\.1)/.test(api)
  if (/:3088\//.test(api)) {
    console.error("Refusing: :3088 is LisaVault's internal development server. Use the live site or your own local copy.")
    process.exit(2)
  }
  console.log(`\nLisaVault Proof ${pkg.version}`)
  console.log(`  site ${site}\n  api  ${api}\n  account ${maskEmail(email)}\n`)
  console.log('  This signs in, adds 2 test items to that account, and deletes them at the end.')
  if (!local && !flag('yes')) {
    console.error('\n  Not a local server. Re-run with --yes once you are sure this is a TEST account.')
    process.exit(2)
  }

  // Follow redirects once (lisavault.com → www.lisavault.com) so "our own site" means the
  // address the vault really runs on; otherwise LisaVault's own host looks like a third party.
  site = await fetch(requestedSite, { redirect: 'follow' }).then((r) => new URL(r.url).origin).catch(() => requestedSite)
  if (site !== new URL(requestedSite).origin) console.log(`  site redirects to ${site} — checking that`)

  const browser = await puppeteer.launch({
    executablePath: findChrome(),
    headless: !flag('headful'),
    defaultViewport: { width: 1440, height: 900 },
    args: ['--no-first-run', '--window-size=1280,900', ...(process.env.CI ? ['--no-sandbox'] : [])],
  })
  const browserVersion = await browser.version()
  const canaries = [makeCanaries('A'), makeCanaries('B')]
  let recorded
  const downgrade = []
  let cleanup = { removed: 0 }
  try {
    recorded = await plantAndRecord({ browser, site, api, email, password, canaries, log, selfTest: flag('self-test') })
    cleanup = await cleanUp({ api, token: recorded.token, created: recorded.created, log })
    if (!flag('skip-downgrade')) {
      for (const scenario of DOWNGRADE_SCENARIOS) downgrade.push(await tryDowngrade({ browser, site, email, password, scenario, log }))
    }
  } finally {
    await browser.close()
  }

  let siteHeaders = null
  if (site.startsWith('https:')) {
    siteHeaders = await fetch(new URL('/vault', site)).then((r) => Object.fromEntries(r.headers)).catch(() => null)
  }

  const results = runChecks({ requests: recorded.requests, canaries, masterPassword: password, site, api, downgrade, siteHeaders })
  const run = {
    proofVersion: pkg.version,
    commit: process.env.GITHUB_SHA ?? null,
    finishedAt: new Date().toISOString(),
    site,
    requestedSite,
    api,
    browser: browserVersion,
    account: maskEmail(email),
    requestCount: recorded.requests.length,
    cleanup,
    verdict: verdict(results),
    results,
    limits: LIMITS,
  }

  mkdirSync(out, { recursive: true })
  const stamp = run.finishedAt.replace(/[:.]/g, '-')
  writeFileSync(join(out, `proof-${stamp}.json`), JSON.stringify(run, null, 2))
  writeFileSync(join(out, `proof-${stamp}.md`), toMarkdown(run))
  writeFileSync(join(out, 'latest.json'), JSON.stringify(run, null, 2))

  console.log('')
  for (const r of results) console.log(`  ${{ pass: '✓', fail: '✗', warn: '!', skip: '-', info: 'i' }[r.status]} ${r.title}\n      ${r.summary}`)
  if (cleanup.error) console.log(`\n  ⚠ ${cleanup.error}`)
  console.log(`\n  Verdict: ${run.verdict}. Report: ${join(out, `proof-${stamp}.md`)}\n`)
  if (flag('self-test')) {
    const caught = results.find((r) => r.id === 'zero-knowledge')?.status === 'fail'
    console.log(caught
      ? '  SELF-TEST PASSED: the planted leak was caught, so a clean run means something.\n'
      : '  SELF-TEST FAILED: a planted leak went unnoticed. Do not trust clean runs until this is fixed.\n')
    process.exit(caught ? 0 : 1)
  }
  process.exit(run.verdict === 'fail' ? 1 : 0)
}

main().catch((err) => {
  console.error(`\n  Proof could not finish: ${err.message}\n`)
  process.exit(3)
})
