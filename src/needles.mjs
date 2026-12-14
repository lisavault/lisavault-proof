/**
 * Canaries and the "needles" we search recorded traffic for.
 *
 * A canary is a value only this run knows. If any form of it shows up in a request, the
 * app sent something readable. "Any form" matters: a value can leave as plain text, URL-
 * encoded, inside base64, as hex, or hashed. A check that only looked for the raw string
 * would pass an app that simply base64-encoded the password before sending it.
 */
import { createHash, randomBytes } from 'node:crypto'

const hex = (n) => randomBytes(n).toString('hex')
const BASE32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'

/** One set of canaries for one vault item. Every value carries a unique random token. */
export function makeCanaries(label) {
  const token = () => `lvp${hex(8)}`
  const host = `${token()}.example.com`
  const totp = Array.from(randomBytes(32), (b) => BASE32[b % 32]).join('')
  return {
    label,
    name: `Proof ${label} ${token()}`,
    username: `${token()}@example.com`,
    password: `Pw!${token()}-${token()}`,
    notes: `Private note ${token()}`,
    host,
    url: `https://${host}/login`,
    totp,
  }
}

/**
 * Base64 fragments that appear in ANY base64 text containing `value`, whatever byte
 * offset it starts at. Base64 works in 3-byte groups, so a value lands in one of three
 * alignments; for each we drop the first and last 4 characters (mixed with neighbours)
 * and keep the middle, which depends only on the value itself.
 */
export function base64Fragments(value) {
  const out = []
  for (const pad of ['', 'a', 'aa']) {
    for (const enc of ['base64', 'base64url']) {
      const s = Buffer.from(pad + value).toString(enc).replace(/=+$/, '')
      const middle = s.slice(4, -4)
      if (middle.length >= 8) out.push(middle)
    }
  }
  return [...new Set(out)]
}

const digest = (alg, value, enc) => createHash(alg).update(value, 'utf8').digest(enc)

/** Every form of a secret we look for. Case-insensitive matching is applied by the caller. */
export function needlesFor(value, { hashes = false } = {}) {
  const list = [
    { form: 'plain text', text: value },
    { form: 'URL-encoded', text: encodeURIComponent(value) },
    { form: 'hex', text: Buffer.from(value).toString('hex') },
    ...base64Fragments(value).map((text) => ({ form: 'base64', text, caseSensitive: true })),
  ]
  if (hashes) {
    for (const alg of ['md5', 'sha1', 'sha256', 'sha512']) {
      list.push({ form: `${alg} (hex)`, text: digest(alg, value, 'hex') })
      list.push({ form: `${alg} (base64)`, text: digest(alg, value, 'base64').replace(/=+$/, ''), caseSensitive: true })
    }
  }
  return dedupe(list)
}

function dedupe(list) {
  const seen = new Set()
  return list.filter((n) => (seen.has(n.text) ? false : (seen.add(n.text), true)))
}

/** The needles for one canary set, each tagged with the field it came from. */
export function canaryNeedles(c) {
  const fields = ['name', 'username', 'password', 'notes', 'host', 'totp']
  return fields.flatMap((field) =>
    needlesFor(c[field], { hashes: field === 'password' }).map((n) => ({ ...n, field, item: c.label })),
  )
}

/** Does `haystack` contain the needle? Returns the needle or null. */
export function findNeedle(haystack, needles) {
  if (!haystack) return null
  const lower = haystack.toLowerCase()
  for (const n of needles) {
    if (n.caseSensitive ? haystack.includes(n.text) : lower.includes(n.text.toLowerCase())) return n
  }
  return null
}

export const sha1Upper = (value) => digest('sha1', value, 'hex').toUpperCase()
export const sha256Hex = (buf) => createHash('sha256').update(buf).digest('hex')
