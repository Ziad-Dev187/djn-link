# What's new — ايه الجديد

## v1.0.4 — security center fix

The security center could refresh in a loop and hang Windows. Fixed.
Opening links from the phone in the background also works on Xiaomi
phones that blocked it before.

مركز الأمان كان ممكن يدخل في حلقة تحديث لا نهائية ويعلّق ويندوز.
اتصلح. وفتح الروابط من الموبايل في الخلفية بقى شغال على هواتف
Xiaomi اللي كانت بتحظره.

## v1.0.3 — links open directly

Links sent to the phone now open directly. Window sizing was fixed,
and the author's name spelling was corrected.

الروابط اللي بتتبعت للموبايل بتفتح مباشرة دلوقتي. اتصلحت أبعاد
النافذة، واتصحح إملاء اسم المؤلف.

## v1.0.2 — link, media, and transfers

Fixes for the link button, media controls, file transfers, and the
security center.

إصلاحات لزر الرابط، والتحكم في الوسائط، ونقل الملفات، ومركز
الأمان.


## v1.0.1 — pairing actually completes now 

Confirming pairing on the laptop could leave the phone waiting forever:
the laptop recorded your confirmation but never told the phone. Fixed on
both sides, with tests for confirming in either order. Sorry about that —
and thank you to the first person who hit it and told us. 

تأكيد الاقتران من اللاب كان ممكن يسيب الموبايل مستني للأبد: اللاب كان
بيسجل تأكيدك بس ما بيبلغش الموبايل. اتصلحت في النسختين، مع اختبارات
للتأكيد بأي ترتيب.

## v1.0.0 — the first official release 

After a lot of building, testing, breaking, and fixing, Djn Link is
officially here.

**The good stuff:**
- Pair your Android phone and Windows laptop once, then they just find
  each other at home. No account, no cloud, no cable.
- Files both ways, landing in a `Djn Link` folder on your Desktop.
  Resumable, cancellable, and nothing ever sends itself.
- Clipboard sync (images too), phone notifications on your laptop with
  replies, phone as touchpad and keyboard, laptop camera on your phone,
  snap-a-photo and scan-a-document straight to your laptop, music control,
  ring-my-phone, and battery at a glance.
- One **Activate all** button walks you through every permission in order.
  You just tap Allow.
- Updates install from inside the app, verified before they touch anything.
- Arabic and English everywhere, proper right-to-left included.

**The careful stuff:**
- Every session gets fresh encryption keys, thrown away after.
- Pairing is protected against someone on your Wi-Fi pretending to be
  your device — compare the six-digit code on both screens, that's your part.
- We attacked our own app three times before launch and fixed everything
  we found. Features that were more risk than value were removed.
- Verification codes are never synced, stored, or shown on the other device.

**Good to know:**
- Both apps must be v1.0.0 to pair for the first time. Already paired with
  an older build? Update both and you're set.
- Android may grey out the notification switch at first (restricted
  settings) — the app shows you the one-time fix.

Thanks for trying it. Tell us what breaks, what you love, and what you
wish it did — that's how the next version gets better. 
