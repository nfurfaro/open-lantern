# Lantern Hub: How Shelter Staff Sign In (Desk Mode)

The Lantern Hub's web pages are open to everyone on the shelter Wi-Fi. There are no user accounts. Shelter staff (coordinators) unlock extra powers in their browser with one shared **Desk PIN**. This is called **desk mode**.

All shell commands below are single-line and work in Fish, Zsh, and Bash.

---

## 1. What desk mode gives you

| Action | Guest (default) | Desk mode |
|---|---|---|
| Check in on Roll Call, post a Need or Offer | ✅ | ✅ |
| Close **their own** Needs & Offers posts (same browser) | ✅ | ✅ |
| Close **anyone's** post made at this Hub | ❌ | ✅ |
| Close posts that arrived from other linked halls | ❌ | ✅ (when this Hub is a coordinator, which `--init` sets up) |
| **Assign & Confirm** posts (auto-closing when marked **Done**) | ❌ | ✅ |
| Pin or clear an **Official Notice** banner across all linked halls | ❌ | ✅ |
| **Mark Safe** or **Dismiss** Roll Call check-ins | ❌ | ✅ |
| Log **Field Teams** (headcount, area, check-in interval) | ❌ | ✅ |
| **Link & Sync** nearby halls (1-tap discovery or `lantern1:...` invite) and **Revoke** compromised Hubs | ❌ | ✅ |
| Rescan **Info & Files** (`--blob-dir`) and carry **Sync Files** (`.lantern-sync`) on USB or phone | ❌ | ✅ |

You can tell desk mode is on by the **Desk** chip in the top-right header bar (when signed out, that chip reads **Desk PIN**). While signed in, the footer also shows **Desk mode is on · sign out**.

---

## 2. Find the Desk PIN

The first time the Hub starts with `--init` (or when pre-built with `--init-fleet`), it creates the Desk PIN, prints it once in a boxed startup banner, and saves it with `0600` permissions next to the vault (`<vault>.desk`, e.g., `lantern.enc.desk`).

| Vault | PIN file |
|---|---|
| `/var/lib/lantern/lantern.enc` | `/var/lib/lantern/lantern.enc.desk` |
| `/tmp/lantern-live/lantern.enc` | `/tmp/lantern-live/lantern.enc.desk` |

On the Hub machine, run:

```sh
cat /var/lib/lantern/lantern.enc.desk
```

(Legacy `<stem>.desk` files like `lantern.desk` are still read automatically if present.)

The PIN is 8 characters, shown as `XXXX-XXXX`. It never uses look-alike characters (no `0`/`O`, no `1`/`I`/`L`), so it is easy to read aloud or copy by hand. To keep the PIN elsewhere, start the Hub with `--desk-pin-file <path>`.

---

## 3. Sign in

1. Tap **Desk PIN** in the top-right header bar on any page (or open `http://<hub-address>/desk`).
2. Optionally enter your name (for example, `Alex`) — this pre-fills your name in **Assign** drawers and appears on `/desk` as *"Signed in as Alex."*
3. Type the PIN. Upper or lower case both work, and dashes or spaces are optional (`abcd efgh` = `ABCD-EFGH`).
4. Tap **Sign in**. You return to the board with the **Desk** chip active in the top-right bar.

Desk mode turns on only in **that one browser**. Every staff phone or laptop signs in separately.

---

## 4. Day-to-day Desk workflows

- **Official Notice:** Open **Desk** → **Official Notice**, enter a short announcement (up to 112 bytes), and tap **Pin Notice** (or **Clear Notice** to remove it across all linked halls).
- **Assign & Confirm posts:** On any Need or Offer, open **Assign**, choose a status (`Assigned`, `Matched`, `Hold`, `Done`, `Unassigned`), enter the assigned unit/person, and tap **Save**. Marking a post **Done** automatically closes it unless you tick **Keep post open**.
- **Resolve Roll Call check-ins:** On `/` or `/roll`, signed-in staff see **Mark Safe** (for local `Need Help` rows) and **Dismiss** buttons directly on each check-in.
- **Field Teams:** Open **Desk** → **Field Team Check-In** to record team name, area, number of people, status, and expected check-in interval. Overdue teams automatically highlight at the top of the board.
- **1-Tap Nearby Hub Linking:** Open **Desk** → **Nearby Hubs** and tap **Scan Nearby Hubs**. When another hall's Hub responds over LoRa or local Wi-Fi/HaLow, compare the two **Match words** (for example, `AMBER SPRUCE`) by voice or radio, then have both coordinators tap **Link & Sync**. Both halls automatically merge their check-ins and posts with zero codes to type. You can also link out-of-range halls via **Team Hubs** (`lantern1:...` invite) or carry updates on a USB stick/phone using **USB / Phone Sync File** (`.lantern-sync`; legacy `.bfferry` uploads are also accepted).
- **Revoke a lost or compromised Hub:** Under **Desk** → **Team Hubs**, tap **Revoke Hub** next to the compromised hall. Its future updates are permanently dropped and its existing entries are marked **Unverified**.
- **If it says "not saved yet":** the block is already active, but this Hub couldn't write to its storage. It retries every 10 seconds and the warning clears once the save works. If the Hub restarts before then, revoke again. An emergency revoke is passed on to other halls only after it is saved, so keep the burn code.

---

## 5. Restoring a Hub from a backup

A restored Hub doesn't know who checked in after the backup was made. If it took new entries straight away, it could replace those people's entries, including a call for help.

1. Stop the Hub, put the backup in place, and run `lantern` once with the same `--vault` and `--channel` plus `--restored`. On the appliance: `sudo systemctl stop lantern`, then `sudo -u lantern lantern --vault /var/lib/lantern/lantern.enc --restored`, then `sudo systemctl start lantern`.
2. Start the Hub normally. It shows that it is catching up, and takes no new entries until another hall confirms it has everything. Direct radio messages get a "NOT LOGGED" reply. People who need help should be told to come to the desk.
3. If no hall is in reach, upload a sync file from one if you can, then sign in at **Desk** and tap **Open now anyway**. Entries made here after the backup may then be replaced.
4. Revoke again any Hub you revoked after the backup was made. Emergency revokes come back from other halls by themselves, but ordinary ones don't.

The Hub refuses to start if its vault is older than the last one saved on this device, or if a used vault has no record here (`<vault>.last-save`). It **can't** notice when a whole folder or SD card was copied back, or when a kit folder that was never started is used again, so always run `--restored` in those cases.

---

## 6. Sign out and timeouts

- **Sign out:** tap **Desk** in the top-right header (or **Desk mode is on · sign out** in the footer), then tap **Sign out of desk mode**.
- **Auto sign-out:** a session ends automatically after **12 hours** (one long shift).
- **Hub restart:** Desk sessions end on restart, so staff sign in again. Guests are not affected — their check-in rows and ownership of their posts live encrypted inside the `LNVT1` vault (`lantern.enc`) and survive restarts.
- **Shared devices:** sign out before handing a phone or tablet to a guest.

---

## 7. Turning desk mode on, or changing the PIN

- **Turn it on:** start the Hub once with `--init`. This creates the `.desk` file if missing without overwriting an existing one.
- **Change the PIN** (for example, after a shift change or leak): stop the Hub, delete `<vault>.desk`, and start it again with `--init` to generate a new random PIN — or write your own 8-character PIN using `23456789ABCDEFGHJKMNPQRSTUVWXYZ`.
- **Turn it off:** delete `<vault>.desk` and restart without `--init`.

---

## 8. Wrong PINs and lockout

- A wrong PIN shows *"That PIN didn't work."*
- After **5 wrong PINs** from one IP address, that IP is locked out for **10 minutes** (even if other devices connect, locked-out IPs are preserved during table eviction).

---

## 9. Security notes

- **The PIN is shared.** Actions are signed with the Hub's key. Share the PIN only with trusted shelter coordinators.
- **The Hub serves plain HTTP** on offline shelter Wi-Fi so any phone captive portal opens without certificate warnings. Enable `ap_isolate=1` in `hostapd` (default in `deploy/appliance/hostapd-lantern.conf`) to block client-to-client Wi-Fi sniffing, and rotate the PIN if you suspect compromise.
- **Session-bound CSRF + Origin checks:** Desk sessions use `HttpOnly; SameSite=Strict` cookies (`bf_desk`), session-bound CSRF tokens, and `Origin == Host` verification on every `POST`.
- **Don't print the PIN on public signs** or QR codes — keep `KIT-CARD.txt` at the staff desk.
