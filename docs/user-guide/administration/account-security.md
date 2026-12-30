# Account Security

**Overview**

Your **Account** page (`#account`) is where you manage your own sign-in
security: adding a two-factor authenticator and reviewing your active sessions.

**Purpose**

Two-factor makes a stolen password useless on its own, and the session list lets
you sign out a browser you left logged in elsewhere.

**How to access**

Open **Account** in the **Administration** group (analysts and admins with a
personal account). A read-only demo session does not show the Account view.

## Turn on two-factor sign-in

1. Open **Account → Two-factor sign-in**. If it shows a pill **off**, press
   **Set up two-factor sign-in**.
2. Watchpost shows a **Secret** and a **Setup URI**. There is **no QR code** —
   enter the secret manually into your authenticator app (TOTP, 6 digits,
   30-second steps).
3. Enter a current **6-digit code** and press **Confirm and turn on**.
4. The pill changes to **on**. From now on, sign-in asks for a code after the
   password.

> **There are no recovery codes.** If you lose your authenticator, an admin must
> reset your two-factor from the **Admin console** — you then sign in with the
> password alone until you re-enroll.

## Turn off two-factor sign-in

Under **Two-factor sign-in**, enter a current code and press **Turn off
two-factor**. (A setup that was started but not confirmed shows **Start over
with a new secret** and is not active.)

## Manage your sessions

The **Your sessions** card lists the active sessions on your account (Started,
Last seen, Expires), with the current browser marked **this browser**. To end
one, press **Revoke** on its row — that browser is signed out on its next
request. Revoking your own current session signs you out.

## Understanding the Results

- The **secret is stored in the database in plain** (not encrypted at rest), so
  anyone who can read the database file could in principle generate codes. This
  is a lab trade-off worth knowing.
- Codes are never stored or logged, and a used code cannot be replayed
  (Watchpost remembers the last accepted time step).
- Wrong codes count toward the same per-account lockout as wrong passwords.

## Related Features

- [Sign in and roles](../getting-started/sign-in-and-roles.md)
- [Admin console](admin-console.md) — reset another user's two-factor.

## Troubleshooting

- **I lost my authenticator** — ask an admin to **Reset two-factor** for your
  account; then sign in with the password and re-enroll.
