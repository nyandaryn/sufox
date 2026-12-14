# 0001. Where secrets live

Status: accepted, 2026-12-14.

## Context

Sufox must keep sudo passwords, and a few secrets of its own (the binding hashes that tie a host record to
what the owner verified, the Sufox Remote signing key). The specification asks for the native keychain
and forbids a plaintext fallback. R01 measured that on Linux the keychain answers any program of the same
user without a prompt.

## Decision

Three providers behind one interface (`packages/vault`), chosen per host by the owner:

1. **System keychain** through `Bun.secrets`. Default where a Secret Service exists. Labelled in the UI and
   in `sufox doctor` with what it does not protect against.
2. **Encrypted vault file.** Argon2id (64 MiB, 3 passes, 4 lanes) derives a 256-bit key from a passphrase
   typed in the desktop app; each entry is AES-256-GCM with a random nonce and the entry name as
   associated data. The key exists only in broker memory (the broker is non-dumpable) and is wiped on lock
   or after an idle period.
3. **Arx.** The secret stays in the configured password manager (ADR 0008).

A host stores a reference (`provider:locator`), never a secret. Sufox's own secrets go to the "managed"
provider, keychain or file, switchable in Settings; switching re-writes them.

There is no fallback chain. A locked or unavailable provider fails the operation with `VAULT_LOCKED` or
`VAULT_UNAVAILABLE`.

## Rejected

- Keychain only: leaves headless Linux with nothing and gives same-user programs the password.
- A file encrypted with a key stored next to it or derived from machine identity: plaintext with extra
  steps.
- Asking for the vault passphrase in the terminal: the terminal belongs to the agent.
- 1Password, Bitwarden: excluded by the specification.

## Cost

The encrypted file needs unlocking after every broker start; until then its hosts fail closed. Three
providers mean three sets of failure messages to keep honest.
