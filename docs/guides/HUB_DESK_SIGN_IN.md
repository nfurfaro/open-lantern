# Lantern Hub: How Shelter Staff Sign In (Desk Mode)

The Lantern Hub's web pages are open to everyone on the shelter Wi-Fi. There are no user accounts. Shelter staff (coordinators) unlock extra powers in their browser with one shared **desk PIN**. This is called **desk mode**.

All shell commands below are single-line and work in Fish, Zsh, and Bash.

---

## 1. What desk mode gives you

| | Guest (default) | Desk mode |
|---|---|---|
| Check in on Roll Call, post a Need/Offer | ✅ | ✅ |
| Close **their own** Board posts (same browser) | ✅ | ✅ |
| Close **anyone's** post made at this Hub | ❌ | ✅ |
| Close posts that arrived over the mesh radio | ❌ | ✅ (only if this Hub is a coordinator, which `lantern --init` sets up) |

You can tell desk mode is on by the **Desk mode** chip in the page header. The footer then says **Desk mode is on · sign out**.

---

## 2. Find the desk PIN

The first time the Hub starts with `--init`, it creates the PIN and stores it in a file next to the vault. Only the Hub's owner account can read that file (permissions 0600). The file name is the vault path with its extension replaced by `.desk`:

| Vault | PIN file |
|---|---|
| `/tmp/lantern-live/lantern.enc` | `/tmp/lantern-live/lantern.desk` |

On the Hub machine, run:

```fish
cat /tmp/lantern-live/lantern.desk
```

The PIN is 8 characters, shown as `XXXX-XXXX`. It never uses look-alike characters (no `0`/`O`, no `1`/`I`/`L`), so it's easy to read aloud or copy by hand.

When the Hub starts, it prints one of these lines:

- `Desk mode on (PIN in …)`: the PIN file was found.
- `Created 0600 desk PIN file at …`: this is the first `--init` run, and a new PIN was just made.
- `Desk mode off: no desk PIN file at …`: there's no PIN, so nobody can sign in. See [§5](#5-turning-desk-mode-on-or-changing-the-pin).

To keep the PIN somewhere else, start the Hub with `--desk-pin-file <path>`.

---

## 3. Sign in

1. Open **`/desk`** on the Hub, for example `http://<hub-address>:8080/desk`. Every page also links to it from the **Hub desk** footer link.
2. Type the PIN. Upper or lower case both work, and the dash and spaces are optional (`abcd efgh` = `ABCD-EFGH`).
3. Tap **Sign in**. You land back on the overview with the **Desk mode** chip showing.

Desk mode only turns on in **that one browser**. Every staff phone or laptop signs in separately.

---

## 4. Sign out and timeouts

- **Sign out:** tap the footer link **Desk mode is on · sign out**. That opens `/desk`. Then tap **Sign out of desk mode**.
- **Auto sign-out:** a session ends by itself after **12 hours**, which is one long shift.
- **Hub restart:** every session ends, and staff sign in again. Guests are not affected, because their check-in rows and their right to close their own posts are saved next to the vault (`<vault>.guests`, `<vault>.posts`).
- **Shared devices:** sign out before handing a device to a guest.

---

## 5. Turning desk mode on, or changing the PIN

- **Turn it on:** start the Hub once with `--init` (keep all your usual flags). This creates the PIN file if it's missing. It never overwrites an existing one.
- **Change the PIN** (for example, after a volunteer leaves): stop the Hub, delete the PIN file, and start it again with `--init` to get a new random PIN. You can also write your own 8-character PIN into the file, using only the characters `23456789ABCDEFGHJKMNPQRSTUVWXYZ`. A file that doesn't hold a valid PIN stops the Hub at startup with an error.
- **Turn it off:** delete the PIN file and restart without `--init`. Then `/desk` says that desk mode isn't set up.

---

## 6. Wrong PINs and lockout

- If you type a wrong PIN, the page says *"That PIN didn't work."*
- After **5 wrong PINs** from one device's IP address, that address is locked out for **10 minutes**. During a lockout, even the right PIN is refused. Other devices are not affected.
- Lockouts and sessions live only in the Hub's memory, so restarting the Hub clears them.

---

## 7. Security notes (read before a real deployment)

- **The PIN is shared.** Every closure is signed with the Hub's key, so the record shows that the Hub closed a post, not which staff member did. Only give the PIN to people you trust with every post on the Board.
- **The Hub serves plain HTTP.** On open Wi-Fi, anyone listening nearby could capture the PIN as it's typed, and capture the session cookie afterwards. Where possible, sign in over a trusted link, for example the Hub's own Wi-Fi with WPA2 or a wired connection. Change the PIN if you suspect it has leaked.
- **The session cookie (`bf_desk`)** is `HttpOnly` and `SameSite=Strict`, so other pages and sites can't use it. Every desk action also needs the page's CSRF token. The Hub stores only a fingerprint of the cookie, never the cookie itself.
- **Don't print the PIN on public signs**, and don't put it in a QR code. Pass it to staff in person.
