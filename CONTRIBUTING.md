# Contributing — المساهمة

Hi! Thanks for stopping by. Djn Link is a small, friendly project and
help of every kind is welcome — bug reports, ideas, translations, code.

## Found a bug?

Open an issue and tell us, in Arabic or English, whichever is easier:
what you did, what you expected, what happened instead, and your phone /
Windows versions. A screenshot helps a lot. If it's a security problem,
please read [SECURITY.md](SECURITY.md) first and contact us privately.

## Have an idea?

Open an issue and describe the moment it would help with — "when I'm…,
I wish…" is the perfect shape. We care more about real moments than
feature lists, and we sometimes remove features that are more risk or
clutter than value. That's a feature, not a bug.

## Want to code?

- `src/windows/` — the Windows app (C# WPF, .NET 8) and its protocol tests.
- `src/android/` — the Android app (pure Java, manual build script).
- `PROTOCOL.md` — how the two talk, in plain language. If you change one
  side, the other side and this file change with it. Always.
- Run the tests before and after: the Windows test project and
  `src/android/tests/run.sh`. Green tests, happy maintainers.
- Write like a human: UI text, comments, and commit messages should sound
  like a person explaining to a person, in Arabic and English where the
  app speaks both.

Small, focused pull requests get merged fastest. And if you're not sure
whether something fits, ask first — we'd rather chat for five minutes
than have you build the wrong thing. 💛
