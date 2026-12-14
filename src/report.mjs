/** Turns check results into a JSON record and a page a person can read. */
const ICON = { pass: '✅', fail: '❌', warn: '⚠️', skip: '⏭️', info: 'ℹ️' }

export function verdict(results) {
  if (results.some((r) => r.status === 'fail')) return 'fail'
  if (results.some((r) => r.status === 'warn')) return 'pass-with-notes'
  return 'pass'
}

export const maskEmail = (email) => email.replace(/^(.).*?(.)?@(.*)$/, (_, a, b, d) => `${a}***${b ?? ''}@${d}`)

export function toMarkdown(run) {
  const lines = [
    `# LisaVault Proof — ${run.verdict === 'fail' ? 'FAILED' : run.verdict === 'pass' ? 'passed' : 'passed, with notes'}`,
    '',
    `- **When:** ${run.finishedAt}`,
    `- **Site checked:** ${run.site}`,
    `- **API:** ${run.api}`,
    `- **Browser:** ${run.browser}`,
    `- **Proof version:** ${run.proofVersion}${run.commit ? ` · commit ${run.commit}` : ''}`,
    `- **Requests recorded:** ${run.requestCount}`,
    '',
    'Proof drives the real web vault in a real browser and records every request it makes. It',
    'cannot see inside the server — it checks only what leaves your browser, which is exactly',
    'what a zero-knowledge design promises about.',
    '',
    '| | Check | Result |',
    '|---|---|---|',
    ...run.results.map((r) => `| ${ICON[r.status]} | ${r.title} | ${r.summary.replace(/\|/g, '\\|')} |`),
    '',
  ]
  for (const r of run.results.filter((x) => x.details.length)) {
    lines.push(`## ${ICON[r.status]} ${r.title}`, '', ...r.details.map((d) => `- ${d}`), '')
  }
  lines.push('## What this does not prove', '', ...run.limits.map((l) => `- ${l}`), '')
  return lines.join('\n')
}

export const LIMITS = [
  'It checks the web vault only. The Android app, iPhone app and browser extension are not covered yet.',
  'It cannot see the server’s code or database. It proves what the server is SENT, not what the server does with it.',
  'It checks one sign-in and two items on one day. A future version of the site could behave differently — which is why it runs on a schedule.',
  'It does not replace an independent human audit of the encryption code.',
]
