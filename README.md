<div align="center">

<img src="design/icon-1024.png" width="120" alt="Djn Link icon">

# Djn Link — دجن لينك

**Your phone and your laptop, finally talking to each other.**
No account. No cloud. No cable. Just the two of them, on your own Wi-Fi.

[العربية](README.ar.md) · [Download](#get-it) · [How it works](#how-it-works) · [Security](SECURITY.md)

</div>

---

You know the moment: a photo is on your phone, you need it on your laptop,
and suddenly you're emailing yourself like it's 2009. Djn Link fixes that
moment — and a bunch of others like it.

Pair your Android phone with your Windows laptop once, with a short code you
compare on both screens. After that they just find each other at home.

## What you can do

- **Send files both ways** — photos, documents, anything. They land in a
  `Djn Link` folder on your Desktop, so you always know where things went.
  Big files resume if the Wi-Fi hiccups, and every transfer can be cancelled.
- **Copy on one, paste on the other** — clipboard sync, including images.
  Verification codes are never synced or stored. We checked.
- **See your phone's notifications on your laptop** — and reply to them,
  dismiss them, or mute a noisy app.
- **Use your phone as a touchpad and keyboard** for your laptop.
- **See your laptop's camera on your phone** — handy for checking the room,
  or framing yourself before a call. It always asks you first.
- **Snap a photo or scan a document** on your phone and watch it appear on
  your laptop a second later.
- **Control your phone's music** from your laptop, ring your phone when it's
  hiding in the couch, and check its battery without picking it up.
- **Update from inside the app** — no trips to GitHub, and every update is
  verified before it installs.

Everything is in Arabic and English, with proper right-to-left layout —
not an afterthought, the way it should be.

## Get it

Grab the latest release: **[Download Djn Link](https://github.com/Ziad-Dev187/djn-link/releases/latest)**

- `DjnLink.exe` for Windows — one file, nothing to install.
- `djn-link.apk` for Android — install it, then tap **Activate all** and just
  approve the permissions as they come up, one after another.

Then open both apps on the same Wi-Fi, tap your laptop on the phone,
compare the six-digit code on both screens, and confirm. That's the whole
setup. Next time, they reconnect on their own.

> **One Android quirk:** because the app is installed from outside the Play
> Store, Android greys out the notification-access switch at first. The app
> walks you through it: Settings → Apps → Djn Link → ⋮ → *Allow restricted
> settings*, then turn the switch on. One time only.

## How it works

Your devices talk directly over your local network — nothing leaves your
home, and there's no server of ours in the middle because there is no server
at all. Every connection is encrypted with fresh keys made for that session
and thrown away after, and pairing is protected so nobody on your Wi-Fi can
pretend to be your phone or your laptop. Files only move when you say so:
nothing is sent automatically, ever.

Curious about the details? The [protocol](PROTOCOL.md) is written down in
plain language, and [SECURITY.md](SECURITY.md) explains what we protect,
what we don't, and how to report a problem.

## A note on trust

This app can do powerful things — that's the point of it. So before this
first official release, we tried to break it three separate times, like an
attacker on your Wi-Fi would, and fixed everything we found. Features that
were more risk than value got removed instead of patched. If you find
something we missed, please tell us — see [SECURITY.md](SECURITY.md).

## Contributing

Bug reports, ideas, and pull requests are welcome. Start with
[CONTRIBUTING.md](CONTRIBUTING.md) — it's short and friendly, promise.

## License

Djn License — free for personal and educational use; commercial use and resale require prior written permission. Copyright © 2026 Ziad Elbadrashini. See `LICENSE`.

---

<div align="center">

Made with care in Egypt 🇪🇬

</div>
<!-- build -->​‌​​​‌​​​‌‌​‌​‌​​‌‌​‌‌‌​​​‌​​​​​​‌​​‌‌​​​‌‌​‌​​‌​‌‌​‌‌‌​​‌‌​‌​‌‌​​‌​​​​​​‌‌​‌‌‌‌​‌‌‌​​‌​​‌‌​‌​​‌​‌‌​​‌‌‌​‌‌​‌​​‌​‌‌​‌‌‌​​‌‌​​​​‌​‌‌​‌‌​​​​‌​​​​​​‌‌​​​​‌​‌‌‌​‌​‌​‌‌‌​‌​​​‌‌​‌​​​​‌‌​‌‌‌‌​‌‌‌​​‌​​​‌‌‌​‌​​​‌​​​​​​‌​‌‌​‌​​‌‌​‌​​‌​‌‌​​​​‌​‌‌​​‌​​​​‌​​​​​​‌​​​‌​‌​‌‌​‌‌​​​‌‌​​​‌​​‌‌​​​​‌​‌‌​​‌​​​‌‌‌​​‌​​‌‌​​​​‌​‌‌‌​​‌‌​‌‌​‌​​​​‌‌​‌​​‌​‌‌​‌‌‌​​‌‌​‌​​‌​​‌​‌‌​​​​‌​​​​​​‌‌​​​‌‌​‌‌‌​​‌​​‌‌​​‌​‌​‌‌​​​​‌​‌‌‌​‌​​​‌‌​​‌​‌​‌‌​​‌​​​​‌​​​​​​​‌‌​​‌​​​‌‌​​​​​​‌‌​​‌​​​‌‌​‌‌​​​‌​‌‌​‌​​‌‌​​​​​​‌‌‌​​​​​‌​‌‌​​​​‌​​​​​​‌‌‌​‌​‌​‌‌‌​​​​​‌‌​‌‌​​​‌‌​‌‌‌‌​‌‌​​​​‌​‌‌​​‌​​​‌‌​​‌​‌​‌‌​​‌​​​​‌​​​​​​​‌‌​​‌​​​‌‌​​​​​​‌‌​​‌​​​‌‌​‌‌​​​‌​‌‌​‌​​‌‌​​​‌​​‌‌​​‌​​​‌​‌‌​‌​​‌‌​​​‌​​‌‌​​‌‌
