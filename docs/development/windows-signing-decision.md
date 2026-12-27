# Windows signing decision

Status: **decision needed from Damian**; nothing is signed yet and the
package manifest says `"signed": false`. This document prices the
options so the choice is one reply, not a research project.

## What signing buys

Authenticode signing removes "unknown publisher", lets SmartScreen
build reputation for a stable identity, and proves the payload was
not altered after signing. It does not make the software safe, does
not replace `MANIFEST.json` SHA-256 verification, and an unsigned
pinned pair remains more trustworthy than a signed unpinned one.

## Options

| Option | Cost shape | SmartScreen | Identity / eligibility | Ops burden |
|---|---|---|---|---|
| Unsigned preview (today) | free | warning on first run, "More info → Run anyway" | none | none; release notes must say unsigned and give hashes |
| OV certificate | annual cert fee (hundreds USD/yr range) | reputation builds over downloads/time; early users still warn | individual or organization identity verification | cert + key custody, sign in CI via secure store, timestamping |
| EV certificate | higher annual fee + hardware token/cloud HSM | immediate reputation | stricter identity verification | token/HSM access from CI is the hard part |
| Azure Trusted Signing | low monthly fee per signing identity (verify current pricing/eligibility before committing) | managed identity, reputation via Microsoft service | eligibility depends on entity type and region; individual availability has changed over time — verify at signup | Azure account already exists for the Brave build; signing via Azure CLI/action, no token to custody |

Prices and eligibility change; verify at purchase time. Do not put a
certificate, token PIN or signing credential in the repo, chat or CI
logs — secure storage / Azure identity only.

## Recommendation

1. **Now**: unsigned preview ZIP (and the Inno installer when it
   ships), hashes in release notes, SmartScreen warning documented.
   This matches the audience (Damian + researchers who verify hashes).
2. **First public release beyond that audience**: try Azure Trusted
   Signing first (account exists, no hardware token, managed
   identity); fall back to OV if eligibility blocks it. EV only if
   immediate reputation is worth the token/HSM friction.
3. **What gets signed**, in order: installer, `reb-windows-host.exe`,
   backend, services, launcher-adjacent executables. Brave component
   DLLs are signed only as part of a deliberate Brave signing pass —
   never partially, or component loading and provenance get murky.
4. **Always**: RFC 3161 timestamping, verify with
   `signtool verify /pa /v` in CI after signing, record signer +
   timestamp in `MANIFEST.json` (`signed: true` only when every
   listed executable verifies), and keep the unsigned-hash path
   working for anyone who prefers it.

## Decision needed

- Signing identity: Damian as individual, or an organization name?
- Timing: unsigned preview until Gate 5 acceptance, or sign the
  first installer?
- Budget ceiling per year for cert/service.

Until answered, builds stay unsigned and say so.
