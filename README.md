# LisaVault Proof

**Check LisaVault's security claims yourself, from the outside.**

LisaVault says your vault is encrypted on your device and its servers cannot read it. You
should not have to take that on trust. Proof opens the real web vault in a real Chrome,
uses it like a person would, and records **every request it sends — to any server**. Then
it checks what left your browser.

It does not need LisaVault's server code, a LisaVault login for staff, or anything from us
but the public website. It only watches what your own browser sends.

## What it checks

| Check | What "pass" means |
|---|---|
| **Nothing typed into an item leaves readable** | Two test items get a unique random value in every field (name, username, password, notes, website, authenticator key). Proof searches every request — and every answer from the server — for 80+ forms of those values: plain, URL-encoded, hex, base64 at every alignment, and hashed. None may appear. |
| **The master password never leaves** | Same search for the master password, including MD5 / SHA-1 / SHA-256 / SHA-512 of it, across every request including sign-in itself. |
| **Key-derivation settings are as published** | The server must state Argon2id, 64 MiB, 3 passes, 4 lanes. |
| **A hostile server cannot weaken them** | Proof plays a malicious server: it replaces the server's answer with dangerously weak settings. The app must stop **before** deriving anything from your password and send nothing. |
| **Stored items are real ciphertext** | Every saved item is `v1.<12-byte IV>.<AES-GCM ciphertext>`, and no IV is ever reused. |
| **Breach check is k-anonymous** | Only the first 5 of 40 SHA-1 characters go to the breach service; never a full hash. |
| **Every server contacted is listed** | Anything not LisaVault's own and not in the published list is flagged. |
| **Security headers** (live site only) | CSP without inline or eval scripts, no framing, HSTS for a year or more, nosniff, a strict referrer policy. |
| **Code fingerprints** | SHA-256 of every script the site served, to compare with a build of the published source. |

A check that saw too little to decide **fails** — it never passes by default.

### What it reports honestly, not as a pass

Some information does leave by design, and LisaVault says so publicly. Proof lists it under
**"Information that does leave"** rather than hiding it. Today that is one thing:

- **Have I Been Pwned** learns 5 characters of a password hash, during the breach check.

Until 14 December 2026 there was a second one: the web vault asked Google for website icons,
which told Google every saved website. Proof's first run flagged it. Icons are now drawn on
your device, and an icon request to anyone now fails the run.

## Run it

You need Node 20+ and Chrome.

```bash
npm install
# Use a TEST account — never the one holding your real passwords.
# Proof adds two test items to it and deletes them when it finishes.
export LV_PROOF_EMAIL='you+proof@example.com'
export LV_PROOF_PASSWORD='…'          # read from the environment so it stays out of shell history
node src/cli.mjs --yes                 # checks https://lisavault.com
```

The report is written to `proof-results/` as Markdown and JSON. The master password is never
written to it, and the email is masked.

**Account must not use two-step sign-in** (Proof cannot type a code from your phone).

Options: `--site`, `--api`, `--out`, `--headful` (watch it work), `--skip-downgrade`,
`--self-test` (see below).

### Don't trust the checker either: `--self-test`

`--self-test` makes the page leak one test password on purpose, hidden as base64 inside a
request body. The run **must** go red. If it doesn't, the checker is broken and a clean run
means nothing. Run it whenever Proof changes.

## Published runs

Proof runs on a schedule on GitHub's servers (`.github/workflows/proof.yml`). Every run's log
and report are public on the repository's Actions page — we cannot edit them after the fact.

## What this does not prove

- It covers the **web vault** only. Android, iPhone and the browser extension are not covered yet.
- It cannot see the server. It proves what the server is **sent**, not what the server does with it
  — which is exactly what a zero-knowledge design makes promises about.
- It checks one sign-in and two items at one moment. That is why it runs on a schedule.
- It does **not** replace an independent human audit of the encryption code.

## For contributors

`npm test` runs the checks against made-up traffic, in both directions: clean traffic must
pass and each kind of planted leak must be caught. Checks are pure functions in
`src/checks.mjs`; what LisaVault publicly claims lives as data in `src/published.mjs`.

## Licence

MIT — see [LICENSE](LICENSE). Use it, adapt it for another end-to-end-encrypted app, and tell us what you find.

## Found a problem?

Open an issue on this repository, or for anything security-sensitive email trakkzyai@gmail.com rather than posting it publicly.
