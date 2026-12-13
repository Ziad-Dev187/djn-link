# Djn Link Protocol v1 (prototype v0.1)

Local-network only. No account, no server, no cloud relay.

## Discovery (UDP 47231)
Broadcast every 3s while app is open / listening:
`DJNLINK1 <deviceId> <tcpPort> <base64-utf8-device-name> <platform>`
Listeners keep entries for 10s. Manual IP entry is always available
(AP-isolation fallback).

## Connection (TCP 47232)
Length-prefixed frames: 4-byte big-endian length + payload. Max frame 1 MiB.

### Handshake (plaintext JSON frames, max 64 KiB)
Both sides send:
```json
{"type":"hello","version":1,"deviceId":"<uuid>","name":"...","platform":"windows|android","pubKey":"<base64 65-byte uncompressed P-256 point>","guest":false}
```
- ECDH P-256 (secp256r1). Raw shared secret = 32-byte X coordinate.
- Session key = SHA-256(sharedSecret || clientDeviceIdUtf8 || serverDeviceIdUtf8).
  Client = TCP initiator, server = listener.
- Short authentication string (SAS): first 3 bytes of
  SHA-256(clientPubKeyBytes || serverPubKeyBytes) as big-endian integer
  mod 1,000,000, zero-padded to 6 digits. Both screens show it; pairing a
  new device requires the user to confirm the same code on both devices.
- A device is trusted only if its deviceId AND public-key fingerprint match
  the stored pairing. Changed key = new pairing, never silent trust.

### Encrypted frames (everything after hello)
Payload = 12-byte random nonce || AES-256-GCM ciphertext || 16-byte tag.
Plaintext first byte is the frame kind:
- `J` + UTF-8 JSON message.
- `C` + 2-byte BE header length + header JSON
  `{"transferId":"<uuid>","offset":<long>}` + raw file bytes (<= 256 KiB).

## JSON messages
- `pair_confirm` {sas} / `pair_result` {accepted, reason?}
- `ping` / `pong`
- `status` {name, battery (0-100 or -1), charging}
- `text` {body} — shown as a message/tray item on the other device
- `link` {url} — open on the other device (http/https only)
- `clipboard` {body} — text clipboard; receiver sets clipboard + history
- `tray` {id, kind: text|link, body, createdAt} — shared shelf item
- `ring` {} — ring the phone even if silent (Android); show alert (Windows)
- `file_offer` {transferId, name, size, sha256, kind: file|photo|clipboard_image}
- `file_accept` {transferId, offset} — offset = bytes already held (.part),
  sender resumes from there
- `file_reject` {transferId, reason?}
- `file_done` {transferId} — receiver verifies SHA-256 of assembled file
- `file_ack` {transferId, ok, error?}
- `recent_photos` {items:[{id,name,thumbBase64}]} — small JPEG thumbs only
- `photo_request` {id} — then a normal file_offer of kind photo

## Guest send (no pairing)
Windows can open a one-time guest window showing a 6-digit code.
Android connects with `guest:true` + `guestCode`. Guest sessions may only
send `text` and `file_offer`, each requiring explicit accept on Windows,
and the code dies after one session or 5 minutes.

## v0.2 messages (hello version 2; version 1 peers still accepted,
## unknown message types are ignored, never fatal)
- `notification_posted` {id, package, appName, title, body, canReply, time}
  — phone → PC. Android 15+ may hide sensitive bodies; forward what the
  OS gives, never invent content.
- `notification_removed` {id} — phone → PC, dismiss the PC copy.
- `notification_reply` {id, text} — PC → phone, uses the notification's
  remote-input action when canReply was true.
- `notification_dismiss` {id} — PC → phone.
- `call_state` {state: ringing|ongoing|ended, name} — phone → PC.
  No phone number by default (privacy); name only when the OS exposes it.
- `media_state` {title, artist, app, playing, positionMs, durationMs}
  — either direction, describes the sender's now-playing.
- `media_control` {action: play_pause|next|previous|volume_up|volume_down|mute}
  — either direction, controls the receiver's media session.
- `remote_input` {kind: move|click|scroll|key|text, dx?, dy?, button?,
  key?, body?} — phone → PC touchpad/keyboard. Paired devices only,
  rate-limited, and the PC shows a visible indicator while active.
- `dnd_state` {enabled} — either direction; sync Do Not Disturb / quiet
  mode. Each side applies what its OS allows and reports honestly.
- `storage_list_request` {requestId, path} / `storage_list`
  {requestId, path, entries:[{name, isDir, size, modified}]} — PC browses
  phone storage the user granted; paths are confined to granted roots.
- `storage_download` {path} — PC → phone; phone answers with a normal
  `file_offer`. No silent reads: browsing requires the phone-side toggle.

## v0.3 messages (hello version 3; older peers accepted, unknown ignored)
- `sync_manifest` {folderId, entries:[{path, size, modified, sha256?}]}
  — sender describes a sync/backup folder; receiver replies
  `sync_want` {folderId, paths:[...]} with only missing/changed files,
  which then arrive as normal `file_offer` with kind `sync`.
  Paths are relative and confined to the sync folder on both sides.
- `file_offer` kind `sensitive` {expiresSeconds} — receiver stores it in a
  protected spot, shows a countdown, and deletes it after first open or
  expiry, whichever comes first.
- `webcam_start` {width, height, fps} / `webcam_stop` {} — PC asks phone
  to stream; phone must show a visible indicator and can stop anytime.
  Frames are encrypted binary frames kind `V` + JPEG bytes (<= 1 MiB).
  v0.3 shows a PC preview window + snapshot-to-clipboard; a system virtual
  camera driver is a later, separate step (stated honestly in UI).
- `file_offer` kind `scan` — phone document capture; PC converts to a
  clean PDF in the receive folder.
- QR/barcode results travel as existing `clipboard` or `remote_input`
  text messages — no new message type needed.
- Automation rules and the security center are local to each app, driven
  by existing events (connect/disconnect, call_state, status battery/
  charging). Panic disconnect = unpair + drop session immediately.

## v0.5 additions
- Webcam direction: `webcam_start` {direction: "phone"|"pc", width, height,
  fps}. "phone" = phone camera streams to PC (v0.3). "pc" = laptop camera
  streams to the phone, which shows a live preview (added v0.5 at the
  owner's direction after phone→PC preview proved unreliable on his
  hardware). `webcam_started`/`webcam_stopped` acknowledgements and kind
  `V` JPEG frames flow from whichever side owns the camera. Either side
  can stop; the camera side always shows a visible indicator.
- Photo/document capture on the phone is a first-class home action:
  capture → immediate `file_offer` kind `photo`/`scan` to the PC.

## v1 session keys (forward secrecy)
Static-static ECDH alone gives the same session key on every reconnect
(no forward secrecy, cross-session replay). From v1.0.0 each `hello`
carries `eph` (fresh ephemeral P-256 public key, base64) and `nonce`
(16 random bytes, base64). Session key =
SHA-256(staticSecret || ephemeralSecret || nonceInitiator || nonceResponder),
initiator = the side that opened the TCP connection. SAS is derived from
both identity public keys and both ephemeral public keys. A peer without
`eph` is legacy: allowed only if already trusted (with an update warning
in UI), never for new pairing.

## v1 frame hardening
Direction-separated keys: kI2R = SHA-256(sessionSecret || 0x01),
kR2I = SHA-256(sessionSecret || 0x02); initiator sends with kI2R,
responder with kR2I. Every encrypted frame carries a per-direction
sequence number (uint64, starting at 0, strictly increasing; gaps allowed
for droppable frames) authenticated as AES-GCM AAD together with the
direction byte and frame kind. Receivers reject seq <= highest seen.
Wire format of a hardened frame payload:
`seq(8 bytes BE) || kind(1 byte) || nonce(12) || ciphertext || tag`,
AAD = direction byte || kind || seq(8 BE). Highest-seen advances only
after successful authentication. Legacy trusted sessions keep the old
single-key format with an update warning. Guest sessions additionally require explicit approval on the PC
before establishment (the 6-digit code alone never establishes a session).

## v6 commitment handshake (official v1)
Initiator sends framed JSON {"type":"commit","version":6,"commit":base64-32B};
responder replies same shape; then initiator hello v6, responder hello v6
(type, version:6 strict int, deviceId, name, platform, pubKey, eph, nonce,
guest:false). Commitment = SHA-256("DJNLINK1-COMMIT\0" || int32BE version ||
len-prefixed(deviceId,name,platform,identityPub,ephPub,nonce) || guestByte0),
len-prefix = uint32BE length || bytes. Transcript =
SHA-256("DJNLINK1-TRANSCRIPT\0" || len-prefixed initiatorCommit ||
len-prefixed responderCommit). SessionSecret =
SHA-256("DJNLINK1-KEY\0" || len-prefixed staticSecret || len-prefixed
ephemeralSecret || len-prefixed transcript). SAS = first 3 bytes BE of
SHA-256("DJNLINK1-SAS\0" || len-prefixed transcript) mod 1,000,000.
Direction keys kI2R/kR2I = SHA-256("DJNLINK1-DIR-I2R\0"/"DJNLINK1-DIR-R2I\0"
|| len-prefixed sessionSecret). Frame wire format unchanged.
Removed in v1 (deny/ignore from old peers): guest send, storage browsing,
automation, sensitive kind, shared tray, DND sync, call banner,
recent-photos pull, auto-backup/receive auto-accept. Legacy direct hello
accepted only for exact trusted deviceId+fingerprint; new pairing needs v6.

## Safety rules
- File names are sanitized to a basename; received files land only in the
  configured receive folder. Partial files use `.part` suffix.
- Size cap per file is user-configurable (default 4 GiB); offers above the
  cap are rejected before any bytes move.
- Links open only for http/https. Clipboard history auto-deletes items that
  look like one-time codes after 60s (local policy, both apps).
- Unpairing deletes trust immediately; the next connection is a new pairing.
