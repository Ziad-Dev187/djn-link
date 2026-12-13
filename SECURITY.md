# Security — الأمان

Djn Link can do powerful things with your phone and laptop, so we take
this seriously and we'd rather be plain about it than impressive.

## What we protect

- **Your traffic stays home.** Devices talk directly on your local
  network. There is no account, no cloud, and no server of ours.
- **Every session is encrypted with fresh keys** made for that connection
  and discarded after. Recording your Wi-Fi today doesn't let anyone read
  it later.
- **Pairing can't be faked quietly.** When you pair, both screens show a
  six-digit code derived from the whole handshake. If someone on your
  network tries to sit in the middle, the codes won't match. Your one job:
  actually compare them, and never confirm a code that differs.
- **Nothing moves without you.** Files are never sent automatically.
  Every incoming file asks first. The laptop camera asks before it opens
  for your phone, and shows a clear indicator while it's on.
- **Verification codes stay put.** Codes in your clipboard or notifications
  are never synced, stored, or mirrored to the other device.
- **Updates are verified** — official source, exact size, and cryptographic
  digest checked before anything installs; on Android the signing
  certificate must match too.

Before v1.0.0 we attacked the app three separate times, the way a hostile
device on your Wi-Fi would, and fixed everything we found. Features whose
risk outweighed their value were removed rather than patched.

## What we don't protect

- **A paired device is trusted.** If someone unlocks your paired phone,
  they can use the features you enabled. Per-feature switches, unpairing,
  and the panic disconnect are your controls. Treat pairing like handing
  over a house key, because it kind of is.
- **Your own computer account.** Other programs running as you can read
  what the app stores, the same as with most desktop apps. Keep your
  Windows account locked.
- **The six-digit code only works if you look.** Confirming without
  comparing defeats the protection. It takes two seconds; please take them.

## Found a problem?

Please don't open a public issue with exploit details. Instead, contact
the maintainer privately through GitHub ([@Ziad-Dev187](https://github.com/Ziad-Dev187))
with what you found and how to reproduce it. We'll confirm, fix, and credit
you in the release notes if you'd like. Thank you for helping keep people's
phones and laptops safe. 💛
