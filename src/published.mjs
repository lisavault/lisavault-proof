/**
 * What LisaVault says in public, written down as data so a run can be measured against it.
 *
 * Every entry here should match a sentence a user can read on lisavault.com/security or the
 * blog. If the product changes, this file changes in the same step — and a run that
 * disagrees with it fails, which is the point.
 */

/** "Argon2id, 64 MiB, 3 passes, 4 lanes" — the account KDF, the same for every account. */
export const ACCOUNT_KDF = { type: 'argon2id', iterations: 3, memory: 65536, parallelism: 4 }

/**
 * Other companies the web vault talks to, and what they learn. Anything not listed here is
 * reported as undeclared.
 *
 * Website icons are NOT here: until 2026-12-14 the web vault asked Google's favicon service
 * (which redirected to t*.gstatic.com), telling Google every saved website. It now draws a
 * letter on the device, so an icon request to anyone is a leak and fails the run.
 */
export const DECLARED_THIRD_PARTIES = [
  {
    host: 'api.pwnedpasswords.com',
    path: /^\/range\/[0-9A-F]{5}$/i,
    learns: 'the first 5 of the 40 characters of a password’s SHA-1 hash (k-anonymity breach check)',
  },
]

/** Security headers we expect the site to send over HTTPS. */
export const MIN_HSTS_SECONDS = 31536000
