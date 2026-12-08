# Security Policy

## Security Model

Lantern is designed for resilient offline community coordination during power and communications outages. Its core security controls include:

- **Encrypted Vault at Rest (`LNVT1`):** Hub signing keys, channel state, and the ops WAL are stored in an encrypted `LNVT1` file protected with RFC 9106 Argon2id key derivation and BLAKE3-SIV-ChaCha20 authenticated encryption. Vault and passphrase/PIN sidecars (`.pass`, `.desk`, `.guests`, `.posts`) are written atomically with `0600` permissions.
- **End-to-End Author Provenance (`P2` / `C3`):** Every synced operation carries a domain-separated Ed25519 signature by its originating key (or Hub key for `[Guest via Hub]` submissions) bound to the channel ID. Compromised relays, USB carriers, or repeaters cannot forge or silently alter another Hub's or member's records.
- **Guest Isolation & Hub Revocation (`C2` / `C6` / `C9`):** Public Wi-Fi guest rows are strictly isolated in per-Hub bounded tables and cannot overwrite keyed members. Blocking a compromised Hub or member key latches permanently across storage faults, drops future traffic from that key, revokes its `Answered` / `Closed` / `BlobPin` / bulletin authority, and quarantines its prior rows.
- **Tamper-Checked Offline Shelf (`/blob/<blake3>`):** Every downloadable `.apk`, `.uf2`, map, or guide is verified against its 32-byte BLAKE3 hash before being served.
- **Host Safety:** Serial device opening in `lantern-meshcore` uses `O_NOFOLLOW` and TTY checks to prevent symlink attacks. Desk-mode state-changing requests require per-page CSRF tokens, use an `HttpOnly; SameSite=Strict` session cookie (stored server-side only as a BLAKE3 fingerprint), and enforce a 5-attempt / 10-minute per-IP PIN lockout.

## Known Limitation: Plain HTTP on Local Shelter Wi-Fi

**The Lantern Hub web portal serves plain HTTP (`http://`), not HTTPS.**

Because Lantern runs completely offline without internet certificate authorities and must work zero-config on arbitrary neighbour phones (including captive portals), it does not serve TLS certificates.

**Security impact:** On an open (unencrypted) Wi-Fi network, a passive eavesdropper within radio range can capture:
1. The shared **desk PIN** when a shelter volunteer types it into `/desk`, and
2. The **desk session cookie** on subsequent requests from that browser.

**Recommended mitigations for deployments:**
- Sign into `/desk` over a **trusted link** whenever possible—ideally wired Ethernet or a **WPA2/WPA3-protected** Wi-Fi network rather than an open AP.
- Never print the desk PIN on public signs or embed it in a QR code; share it in person only with trusted coordinators.
- If you suspect the desk PIN has leaked or a volunteer's device was lost, stop the Hub, delete the `.desk` file, and restart with `--init` to generate a fresh PIN (restarting also invalidates all active in-memory desk sessions).
- See [docs/guides/HUB_DESK_SIGN_IN.md](docs/guides/HUB_DESK_SIGN_IN.md#7-security-notes-read-before-a-real-deployment) for operational guidance.

## Out-of-Scope Threat Model

Lantern is built for open community mutual aid and shelter coordination. It is **not** designed to provide:
- Anonymity against local physical or RF direction-finding observers,
- Traffic-analysis resistance over stock MeshCore LoRa or local Wi-Fi, or
- Individual authenticated user accounts for guests on the community board.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities privately through GitHub Security Advisories:

- **Advisory URL:** <https://github.com/nfurfaro/open-lantern/security/advisories/new>

Please include:
- A clear description of the issue and affected crate/component (`lantern-crypto`, `lantern-ops`, `lantern-meshcore`, or `lantern`),
- Minimal reproduction steps, proof-of-concept inputs, or failing test case, and
- Any known impact or suggested mitigation.

We aim to acknowledge reports within 72 hours and coordinate a fix before public disclosure.
