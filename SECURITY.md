# Security Policy

## Security Model

Lantern is designed for resilient offline community coordination during power and communications outages. Its core security controls include:

- **Encrypted Vault at Rest (`LNVT1`):** Hub signing keys, channel state, the ops WAL, and guest/post ownership tables are stored inside an authenticated `LNVT1` container (`BLAKE3-SIV-ChaCha20`), written atomically with `0600` permissions. Lantern supports two explicit key modes:
  - **Appliance Keyfile Mode (`--init` default, `KDF_ID = 0x02`):** Generates a `0600` 32-byte random keyfile (`<vault>.key`) beside the vault so an unattended Raspberry Pi or shelter box can reboot cleanly after a power cut with zero Argon2id RAM spike. In this mode, the vault guarantees **cryptographic identity, tamper-detection, and atomic WAL integrity** (and encrypts `.lantern-sync` USB bundles), **not** confidentiality against someone who steals the unlocked SD card together with `<vault>.key`.
  - **Passphrase Mode (`LANTERN_PASSPHRASE` or `--passphrase-file`, `KDF_ID = 0x01`):** Derives the vault key via RFC 9106 Argon2id (with header parameter caps before allocation) and **never** writes a `.pass` or `.key` file beside the vault—providing full confidentiality at rest if the disk is stolen while powered off.
- **End-to-End Author Provenance (`P2` / `C3`):** Every synced operation carries a domain-separated Ed25519 signature by its originating key (or Hub key for `[Guest via Hub]` submissions) bound to the channel ID. Compromised relays, USB carriers, or repeaters cannot forge or silently alter another Hub's or member's records.
- **Guest Isolation & Hub Revocation (`C2` / `C6` / `C9`):** Public Wi-Fi guest rows are strictly isolated in per-Hub bounded tables and cannot overwrite keyed members. Blocking a compromised Hub or member key latches permanently across storage faults, drops future traffic from that key, revokes its `Answered` / `Closed` / `BlobPin` / bulletin authority, and quarantines its prior rows.
- **Tamper-Checked Offline Shelf (`/blob/<blake3>`):** Every downloadable `.apk`, `.uf2`, map, or guide is verified against its 32-byte BLAKE3 hash before being served.
- **Host Safety:** Serial device opening in `lantern-meshcore` uses `O_NOFOLLOW` and TTY checks to prevent symlink attacks. The only symlinks accepted are the appliance's root-created `/dev/ttyLANTERN_*` udev names, which are resolved to a `/dev/ttyACM*` or `/dev/ttyUSB*` node before that open. Desk-mode state-changing requests require per-page CSRF tokens, use an `HttpOnly; SameSite=Strict` session cookie (stored server-side only as a BLAKE3 fingerprint), and enforce a 5-attempt / 10-minute per-IP PIN lockout.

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

## Known Limitation: Cleartext Over-the-Air RF & Local UDP Sync

**Over-the-air MeshCore/Meshtastic raw sync frames (`0x20`–`0x24`) and local Wi-Fi / HaLow UDP sync datagrams are signed for authenticity (`Ed25519`) but are NOT encrypted for confidentiality.**

Because Lantern coordinates public shelter Roll Call, mutual-aid Needs & Offers, and community notices over stock MeshCore/Meshtastic repeaters and camp LANs:
- Anyone within local radio or LAN range can passively read synced guest names, check-in notes, mutual-aid posts, and field-team coordinates.
- Cryptographic `Ed25519` signatures guarantee **authenticity and tamper-resistance** (unauthorized radios cannot forge, alter, or silently close records), **not privacy**.
- By contrast, local vaults (`LNVT1`) and portable `.lantern-sync` / `.bfferry` USB/phone sync files are authenticated and encrypted with BLAKE3-SIV-ChaCha20.
- Do **not** enter sensitive personal medical IDs, home security details, or private secrets into Roll Call notes, Needs & Offers, or Field Team check-ins.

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
