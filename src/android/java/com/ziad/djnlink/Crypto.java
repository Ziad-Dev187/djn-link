package com.ziad.djnlink;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.PKCS8EncodedKeySpec;

import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Identity + session cryptography, exactly per PROTOCOL.md:
 * ECDH P-256 (secp256r1), 65-byte uncompressed public point.
 * v1 session keys (forward secrecy): each hello carries a fresh
 * ephemeral P-256 key `eph` + 16-byte `nonce`; session key =
 * SHA-256(staticSecret || ephemeralSecret || nonceInitiator ||
 * nonceResponder), initiator = TCP opener; SAS from both identity and
 * both ephemeral public keys. A peer without `eph` is legacy: allowed
 * only if already trusted, never for new pairing (legacy key/SAS keep
 * the pre-v1 formulas for that trusted-reconnect path only).
 * Frames = nonce(12) || AES-256-GCM ciphertext || tag(16).
 *
 * The identity private key is generated in software (Android Keystore EC
 * key-agreement needs API 31+ and a non-exportable key, which would break
 * older phones), then wrapped with an AES-256-GCM key that lives inside
 * Android Keystore and never leaves it. Only the wrapped bytes are stored,
 * in app-private preferences. If Keystore wrapping is unavailable the key
 * falls back to app-private storage and that fact is recorded + surfaced.
 */
final class Crypto {
    private static final String PREFS = "identity";
    private static final String WRAP_ALIAS = "djnlink_identity_wrap";
    private static final SecureRandom RNG = new SecureRandom();

    private Crypto() {}

    static final class Identity {
        final KeyPair keyPair;
        final byte[] pubBytes;      // 65-byte uncompressed point
        final String fingerprint;   // hex SHA-256 of pubBytes
        final boolean keystoreWrapped;
        /** True when a corrupt stored identity was quarantined and a
         *  fresh one minted: peers must re-pair (changed key). */
        final boolean recovered;
        Identity(KeyPair kp, byte[] pub, boolean wrapped) {
            this(kp, pub, wrapped, false);
        }
        Identity(KeyPair kp, byte[] pub, boolean wrapped, boolean recovered) {
            keyPair = kp; pubBytes = pub; keystoreWrapped = wrapped;
            this.recovered = recovered;
            fingerprint = hex(sha256(pub));
        }
    }

    static synchronized Identity loadOrCreateIdentity(Context ctx) throws Exception {
        SharedPreferences p = ctx.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        boolean recovered = false;
        String pubB64 = p.getString("pub", null);
        String privB64 = p.getString("priv", null);
        boolean wrapped = p.getBoolean("wrapped", false);
        if (pubB64 != null && privB64 != null) {
            try {
                byte[] pub = Base64.decode(pubB64, Base64.NO_WRAP);
                byte[] privPkcs8;
                if (wrapped) {
                    String ivB64 = p.getString("iv", null);
                    if (ivB64 == null) throw new IllegalStateException("missing iv");
                    privPkcs8 = unwrap(Base64.decode(privB64, Base64.NO_WRAP),
                            Base64.decode(ivB64, Base64.NO_WRAP));
                } else {
                    if (p.contains("iv")) {
                        throw new IllegalStateException("wrapped flag tampered");
                    }
                    privPkcs8 = Base64.decode(privB64, Base64.NO_WRAP);
                }
                KeyFactory kf = KeyFactory.getInstance("EC");
                PrivateKey priv = kf.generatePrivate(new PKCS8EncodedKeySpec(privPkcs8));
                java.util.Arrays.fill(privPkcs8, (byte) 0);
                PublicKey pubKey = decodePublic(pub);
                // Self-verify pub/priv match (sign + verify): a
                // mismatched pair previously left identity broken
                // forever with no recovery path.
                byte[] challenge = new byte[32];
                RNG.nextBytes(challenge);
                java.security.Signature signer =
                        java.security.Signature.getInstance("SHA256withECDSA");
                signer.initSign(priv);
                signer.update(challenge);
                byte[] sig = signer.sign();
                java.security.Signature verifier =
                        java.security.Signature.getInstance("SHA256withECDSA");
                verifier.initVerify(pubKey);
                verifier.update(challenge);
                if (!verifier.verify(sig)) {
                    throw new IllegalStateException("identity pub/priv mismatch");
                }
                return new Identity(new KeyPair(pubKey, priv), pub, wrapped);
            } catch (Exception corrupt) {
                // Quarantine corrupt identity and mint a fresh one.
                // Peers will see a changed key and require re-pairing;
                // that is honest recovery, not a permanent dead app.
                p.edit().remove("pub").remove("priv").remove("iv")
                        .remove("wrapped").commit();
                recovered = true;
            }
        }
        KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
        gen.initialize(new ECGenParameterSpec("secp256r1"), RNG);
        KeyPair kp = gen.generateKeyPair();
        byte[] pub = encodePublic((ECPublicKey) kp.getPublic());
        byte[] privPkcs8 = kp.getPrivate().getEncoded();
        SharedPreferences.Editor e = p.edit();
        e.putString("pub", Base64.encodeToString(pub, Base64.NO_WRAP));
        boolean ok = false;
        try {
            byte[][] wrappedBytes = wrap(privPkcs8);
            e.putString("priv", Base64.encodeToString(wrappedBytes[1], Base64.NO_WRAP));
            e.putString("iv", Base64.encodeToString(wrappedBytes[0], Base64.NO_WRAP));
            ok = true;
        } catch (Exception ex) {
            e.putString("priv", Base64.encodeToString(privPkcs8, Base64.NO_WRAP));
            e.remove("iv");
        }
        e.putBoolean("wrapped", ok);
        boolean committed = e.commit();
        java.util.Arrays.fill(privPkcs8, (byte) 0);
        if (!committed) {
            throw new IllegalStateException("identity could not be saved");
        }
        return new Identity(kp, pub, ok, recovered);
    }

    private static SecretKey wrapKey() throws Exception {
        KeyStore ks = KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        if (ks.containsAlias(WRAP_ALIAS)) {
            return (SecretKey) ks.getKey(WRAP_ALIAS, null);
        }
        javax.crypto.KeyGenerator kg = javax.crypto.KeyGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        KeyGenParameterSpec.Builder b = new KeyGenParameterSpec.Builder(WRAP_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256);
        if (Build.VERSION.SDK_INT >= 28) b.setUnlockedDeviceRequired(false);
        kg.init(b.build());
        return kg.generateKey();
    }

    private static byte[][] wrap(byte[] plain) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, wrapKey());
        byte[] iv = c.getIV();
        byte[] ct = c.doFinal(plain);
        return new byte[][]{iv, ct};
    }

    private static byte[] unwrap(byte[] ct, byte[] iv) throws Exception {
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE, wrapKey(), new GCMParameterSpec(128, iv));
        return c.doFinal(ct);
    }

    static byte[] encodePublic(ECPublicKey pub) {
        ECPoint w = pub.getW();
        byte[] out = new byte[65];
        out[0] = 0x04;
        byte[] x = fixed32(w.getAffineX());
        byte[] y = fixed32(w.getAffineY());
        System.arraycopy(x, 0, out, 1, 32);
        System.arraycopy(y, 0, out, 33, 32);
        return out;
    }

 // NIST P-256 domain parameters (FIPS 186-4): y^2 = x^3 - 3x + b (mod p).
    private static final BigInteger P256_P = new BigInteger(
            "FFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF", 16);
    private static final BigInteger P256_B = new BigInteger(
            "5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B", 16);

    /**
     * Decode a peer public point WITH full validation. The identity key is
     * static (same ECDH key every session), so an unvalidated point is an
     * invalid-curve oracle: a small-order / twist point confines the shared
     * secret to a tiny set, and repeated connections can recover the
     * private key factor by factor. KeyFactory/ECDH providers are not
     * guaranteed to check this, so we check ourselves: coordinates in
     * [0, p), point on the curve (which also excludes the identity —
     * (0,0) does not satisfy the equation because b != 0). P-256 has
     * cofactor 1, so every on-curve point except identity has prime order;
     * there are no small-order points to reject beyond this.
     */
    static PublicKey decodePublic(byte[] point) throws Exception {
        if (point == null || point.length != 65 || point[0] != 0x04) {
            throw new IllegalArgumentException("bad public point");
        }
        BigInteger x = new BigInteger(1, slice(point, 1, 32));
        BigInteger y = new BigInteger(1, slice(point, 33, 32));
        if (x.signum() < 0 || y.signum() < 0
                || x.compareTo(P256_P) >= 0 || y.compareTo(P256_P) >= 0) {
            throw new IllegalArgumentException("public point out of range");
        }
        BigInteger lhs = y.multiply(y).mod(P256_P);
        BigInteger rhs = x.multiply(x).multiply(x)
                .subtract(x.multiply(BigInteger.valueOf(3)))
                .add(P256_B).mod(P256_P);
        if (!lhs.equals(rhs)) {
            throw new IllegalArgumentException("public point not on curve");
        }
        AlgorithmParameters params = AlgorithmParameters.getInstance("EC");
        params.init(new ECGenParameterSpec("secp256r1"));
        ECParameterSpec spec = params.getParameterSpec(ECParameterSpec.class);
        return KeyFactory.getInstance("EC").generatePublic(
                new ECPublicKeySpec(new ECPoint(x, y), spec));
    }

    private static byte[] fixed32(BigInteger v) {
        byte[] raw = v.toByteArray();
        byte[] out = new byte[32];
        int srcPos = Math.max(0, raw.length - 32);
        int len = Math.min(32, raw.length);
        System.arraycopy(raw, srcPos, out, 32 - len, len);
        return out;
    }

    private static byte[] slice(byte[] a, int off, int len) {
        byte[] out = new byte[len];
        System.arraycopy(a, off, out, 0, len);
        return out;
    }

    /** Raw ECDH shared secret: 32-byte X coordinate. */
    static byte[] sharedSecret(PrivateKey priv, PublicKey peerPub) throws Exception {
        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        ka.init(priv);
        ka.doPhase(peerPub, true);
        byte[] secret = ka.generateSecret();
        boolean allZero = true;
        for (byte b : secret) if (b != 0) { allZero = false; break; }
        if (allZero || secret.length == 0) {
            throw new IllegalStateException("degenerate ECDH secret");
        }
        if (secret.length == 32) return secret;
        byte[] out = new byte[32];
        int srcPos = Math.max(0, secret.length - 32);
        int len = Math.min(32, secret.length);
        System.arraycopy(secret, srcPos, out, 32 - len, len);
        return out;
    }

    /**
     * One session's ephemeral key material. Fresh per hello, never stored,
     * destroyed right after key derivation. Java PrivateKey objects cannot
     * be reliably zeroized in memory (the scalar may live in provider
     * internals / immutable BigInteger), so we: never encode the private
     * key to bytes, call destroy() when the provider supports it, drop the
     * only reference immediately after derivation, and zeroize every
     * secret byte array we do control.
     */
    static final class Ephemeral {
        KeyPair keyPair;
        final byte[] pubBytes;  // 65-byte uncompressed point, goes in hello
        final byte[] nonce;     // 16 random bytes, goes in hello
        Ephemeral(KeyPair kp, byte[] pub, byte[] nonce) {
            keyPair = kp; pubBytes = pub; this.nonce = nonce;
        }
        void destroy() {
            if (keyPair != null) {
                try {
                    if (keyPair.getPrivate() instanceof javax.security.auth.Destroyable) {
                        ((javax.security.auth.Destroyable) keyPair.getPrivate()).destroy();
                    }
                } catch (Exception ignored) {}
                keyPair = null;
            }
        }
    }

    static Ephemeral newEphemeral() throws Exception {
        KeyPairGenerator gen = KeyPairGenerator.getInstance("EC");
        gen.initialize(new ECGenParameterSpec("secp256r1"), RNG);
        KeyPair kp = gen.generateKeyPair();
        byte[] nonce = new byte[16];
        RNG.nextBytes(nonce);
        return new Ephemeral(kp, encodePublic((ECPublicKey) kp.getPublic()), nonce);
    }

    /** v1 session key, exactly per PROTOCOL.md «v1 session keys»:
     *  SHA-256(staticSecret || ephemeralSecret || nonceInitiator ||
     *  nonceResponder). Initiator = the side that opened the TCP
     *  connection. Secrets are raw 32-byte ECDH X coordinates. */
    static byte[] sessionKeyV1(byte[] staticSecret, byte[] ephemeralSecret,
                               byte[] nonceInitiator, byte[] nonceResponder) {
        if (staticSecret == null || staticSecret.length != 32
                || ephemeralSecret == null || ephemeralSecret.length != 32
                || nonceInitiator == null || nonceInitiator.length != 16
                || nonceResponder == null || nonceResponder.length != 16) {
            throw new IllegalArgumentException("bad v1 key material lengths");
        }
        MessageDigest md = sha256Digest();
        md.update(staticSecret);
        md.update(ephemeralSecret);
        md.update(nonceInitiator);
        md.update(nonceResponder);
        return md.digest();
    }

    /** v1 SAS: first 3 bytes of SHA-256(initiatorIdentityPub ||
     *  responderIdentityPub || initiatorEphPub || responderEphPub) as a
     *  big-endian integer mod 1,000,000, zero-padded to 6 digits. Binding
     *  the ephemeral keys into the SAS is what makes a MITM who swaps
     *  ephemeral keys change the code the user compares. */
    static String sasV1(byte[] initiatorIdPub, byte[] responderIdPub,
                        byte[] initiatorEphPub, byte[] responderEphPub) {
        MessageDigest md = sha256Digest();
        md.update(initiatorIdPub);
        md.update(responderIdPub);
        md.update(initiatorEphPub);
        md.update(responderEphPub);
        byte[] h = md.digest();
        int v = ((h[0] & 0xff) << 16) | ((h[1] & 0xff) << 8) | (h[2] & 0xff);
        return String.format(java.util.Locale.US, "%06d", v % 1000000);
    }


    // ---- round 3: commitment + transcript binding -------------------------
    // Canonical length-prefixed encoding. Every variable field is
    // uint32-BE length || bytes, so field boundaries can never be
    // shifted to make two different hellos hash alike.
    private static void updateField(MessageDigest md, byte[] field) {
        if (field == null) field = new byte[0];
        int n = field.length;
        md.update((byte) (n >>> 24));
        md.update((byte) (n >>> 16));
        md.update((byte) (n >>> 8));
        md.update((byte) n);
        md.update(field);
    }

    private static void updateField(MessageDigest md, String field) {
        updateField(md, field == null ? new byte[0]
                : field.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Commitment sent BEFORE the hello reveal. It binds every
     * security-relevant hello field, so a MITM must commit to its
     * identity/ephemeral keys on both legs before learning either
     * real endpoint's keys and cannot grind a 6-digit SAS collision
     * offline after seeing the target code.
     */
    static byte[] helloCommitment(int version, String deviceId, String name,
                                  String platform, byte[] identityPub,
                                  byte[] ephemeralPub, byte[] nonce,
                                  boolean guest) {
        if (identityPub == null || identityPub.length != 65
                || ephemeralPub == null || ephemeralPub.length != 65
                || nonce == null || nonce.length != 16) {
            throw new IllegalArgumentException("bad commitment material");
        }
        MessageDigest md = sha256Digest();
        md.update("DJNLINK1-COMMIT\0".getBytes(StandardCharsets.UTF_8));
        md.update((byte) (version >>> 24));
        md.update((byte) (version >>> 16));
        md.update((byte) (version >>> 8));
        md.update((byte) version);
        updateField(md, deviceId);
        updateField(md, name);
        updateField(md, platform);
        updateField(md, identityPub);
        updateField(md, ephemeralPub);
        updateField(md, nonce);
        md.update((byte) (guest ? 1 : 0));
        return md.digest();
    }

    static boolean commitmentMatches(byte[] expected, int version,
                                     String deviceId, String name,
                                     String platform, byte[] identityPub,
                                     byte[] ephemeralPub, byte[] nonce,
                                     boolean guest) {
        if (expected == null || expected.length != 32) return false;
        try {
            byte[] actual = helloCommitment(version, deviceId, name, platform,
                    identityPub, ephemeralPub, nonce, guest);
            return MessageDigest.isEqual(expected, actual);
        } catch (Exception e) {
            return false;
        }
    }

    /** Hash of both commitments in initiator/responder order. The
     *  commitments themselves bind both complete hellos. */
    static byte[] transcriptHash(byte[] initiatorCommitment,
                                 byte[] responderCommitment) {
        if (initiatorCommitment == null || initiatorCommitment.length != 32
                || responderCommitment == null
                || responderCommitment.length != 32) {
            throw new IllegalArgumentException("bad transcript commitments");
        }
        MessageDigest md = sha256Digest();
        md.update("DJNLINK1-TRANSCRIPT\0".getBytes(StandardCharsets.UTF_8));
        updateField(md, initiatorCommitment);
        updateField(md, responderCommitment);
        return md.digest();
    }

    static byte[] sessionKeyV2(byte[] staticSecret, byte[] ephemeralSecret,
                               byte[] transcriptHash) {
        if (staticSecret == null || staticSecret.length != 32
                || ephemeralSecret == null || ephemeralSecret.length != 32
                || transcriptHash == null || transcriptHash.length != 32) {
            throw new IllegalArgumentException("bad v2 key material lengths");
        }
        MessageDigest md = sha256Digest();
        md.update("DJNLINK1-KEY\0".getBytes(StandardCharsets.UTF_8));
        updateField(md, staticSecret);
        updateField(md, ephemeralSecret);
        updateField(md, transcriptHash);
        return md.digest();
    }

    static String sasV2(byte[] transcriptHash) {
        if (transcriptHash == null || transcriptHash.length != 32) {
            throw new IllegalArgumentException("bad transcript hash");
        }
        MessageDigest md = sha256Digest();
        md.update("DJNLINK1-SAS\0".getBytes(StandardCharsets.UTF_8));
        updateField(md, transcriptHash);
        byte[] h = md.digest();
        int v = ((h[0] & 0xff) << 16) | ((h[1] & 0xff) << 8) | (h[2] & 0xff);
        return String.format(java.util.Locale.US, "%06d", v % 1000000);
    }

    static byte[][] directionKeysV2(byte[] sessionSecret) {
        if (sessionSecret == null || sessionSecret.length != 32) {
            throw new IllegalArgumentException("bad session secret");
        }
        MessageDigest md = sha256Digest();
        md.update("DJNLINK1-DIR-I2R\0".getBytes(StandardCharsets.UTF_8));
        updateField(md, sessionSecret);
        byte[] kI2R = md.digest();
        md.update("DJNLINK1-DIR-R2I\0".getBytes(StandardCharsets.UTF_8));
        updateField(md, sessionSecret);
        byte[] kR2I = md.digest();
        return new byte[][]{kI2R, kR2I};
    }

    /** Legacy rule (PROTOCOL.md): a peer without `eph` is allowed only if
     *  already trusted, never for new pairing. */
    static boolean legacyAllowed(boolean peerHasEph, boolean alreadyTrusted) {
        return peerHasEph || alreadyTrusted;
    }

    /** Pre-v1 session key — legacy trusted reconnects only. */
    static byte[] sessionKey(byte[] shared, String clientId, String serverId) {
        MessageDigest md = sha256Digest();
        md.update(shared);
        md.update(clientId.getBytes(StandardCharsets.UTF_8));
        md.update(serverId.getBytes(StandardCharsets.UTF_8));
        return md.digest();
    }

    static String sas(byte[] clientPub, byte[] serverPub) {
        MessageDigest md = sha256Digest();
        md.update(clientPub);
        md.update(serverPub);
        byte[] h = md.digest();
        int v = ((h[0] & 0xff) << 16) | ((h[1] & 0xff) << 8) | (h[2] & 0xff);
        return String.format(java.util.Locale.US, "%06d", v % 1000000);
    }

    static byte[] encrypt(byte[] key, byte[] plain) throws Exception {
        if (key == null || key.length != 32 || plain == null) {
            throw new IllegalArgumentException("bad encrypt input");
        }
 // Random 96-bit nonce per frame. v1 session keys are fresh per
 // session (ephemeral ECDH), but legacy trusted reconnects still
 // derive the old static-static key, identical across reconnects —
 // a counter nonce restarting per session would reuse (key, nonce)
 // pairs there and break GCM. Random nonces keep collision
 // probability negligible (~n^2/2^97) for any realistic frame count.
        byte[] nonce = new byte[12];
        RNG.nextBytes(nonce);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE,
                new javax.crypto.spec.SecretKeySpec(key, "AES"),
                new GCMParameterSpec(128, nonce));
        byte[] ct = c.doFinal(plain); // ciphertext || 16-byte tag
        byte[] out = new byte[12 + ct.length];
        System.arraycopy(nonce, 0, out, 0, 12);
        System.arraycopy(ct, 0, out, 12, ct.length);
        return out;
    }

 // ---- v1 frame hardening (PROTOCOL.md) ---------------------------------
 // Direction-separated keys: kI2R = SHA-256(sessionSecret || 0x01),
 // kR2I = SHA-256(sessionSecret || 0x02); initiator sends with kI2R,
 // responder with kR2I. Wire format of a hardened frame payload:
 // seq(8, BE uint64) || kind(1) || nonce(12) || ciphertext || tag(16)
 // AAD = directionByte(1) || kind(1) || seq(8, BE), where directionByte
 // is 0x01 for initiator->responder and 0x02 for responder->initiator.
 // seq starts at 0 per direction, strictly increasing (gaps allowed for
 // droppable frames); receivers reject seq <= highest authenticated seq.
 // The kind byte travels in the clear because it is part of the AAD and
 // must be known before decryption; it is authenticated, and the
 // decrypted plaintext kind must match it. Legacy trusted sessions keep
 // the old single-key nonce||ct format (encrypt/decrypt above).
    static final byte DIR_I2R = 0x01;
    static final byte DIR_R2I = 0x02;

    /** [kI2R, kR2I] from the v1 session secret. */
    static byte[][] directionKeys(byte[] sessionSecret) {
        if (sessionSecret == null || sessionSecret.length != 32) {
            throw new IllegalArgumentException("bad session secret");
        }
        MessageDigest md = sha256Digest();
        md.update(sessionSecret);
        md.update(DIR_I2R);
        byte[] kI2R = md.digest();
        md.update(sessionSecret);
        md.update(DIR_R2I);
        byte[] kR2I = md.digest();
        return new byte[][]{kI2R, kR2I};
    }

    private static byte[] frameAad(byte direction, byte kind, long seq) {
        byte[] aad = new byte[10];
        aad[0] = direction;
        aad[1] = kind;
        for (int i = 0; i < 8; i++) aad[2 + i] = (byte) (seq >>> (56 - 8 * i));
        return aad;
    }

    static byte[] encryptV1(byte[] key, byte direction, long seq, byte[] plain)
            throws Exception {
        if (key == null || key.length != 32 || plain == null || plain.length == 0
                || seq < 0 || (direction != DIR_I2R && direction != DIR_R2I)) {
            throw new IllegalArgumentException("bad v1 encrypt input");
        }
        byte kind = plain[0];
        byte[] nonce = new byte[12];
        RNG.nextBytes(nonce);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE,
                new javax.crypto.spec.SecretKeySpec(key, "AES"),
                new GCMParameterSpec(128, nonce));
        c.updateAAD(frameAad(direction, kind, seq));
        byte[] ct = c.doFinal(plain);
        byte[] out = new byte[8 + 1 + 12 + ct.length];
        System.arraycopy(frameAad(direction, kind, seq), 2, out, 0, 8);
        out[8] = kind;
        System.arraycopy(nonce, 0, out, 9, 12);
        System.arraycopy(ct, 0, out, 21, ct.length);
        return out;
    }

    static final class V1Frame {
        final long seq;
        final byte[] plain;
        V1Frame(long seq, byte[] plain) { this.seq = seq; this.plain = plain; }
    }

    /** Thrown for replayed / out-of-order seq (checked before decryption,
     *  no state is mutated, so a forged huge seq cannot poison the window:
     *  highestSeq only advances after a frame authenticates). */
    static final class ReplayException extends Exception {
        ReplayException(long seq, long highest) {
            super("replayed frame seq " + seq + " <= " + highest);
        }
    }

    static V1Frame decryptV1(byte[] key, byte direction, byte[] payload,
                             long highestSeq) throws Exception {
        if (key == null || key.length != 32 || payload == null
                || payload.length < 21 + 16
                || (direction != DIR_I2R && direction != DIR_R2I)) {
            throw new IllegalArgumentException("short v1 frame");
        }
        long seq = 0;
        for (int i = 0; i < 8; i++) seq = (seq << 8) | (payload[i] & 0xffL);
 // uint64 with the top bit set is > Long.MAX_VALUE; a legitimate
 // sender starting at 0 never reaches it. Reject rather than wrap
 // into negative seq space where replay checks could be confused.
        if (seq < 0) throw new IllegalArgumentException("seq overflow");
        if (seq <= highestSeq) throw new ReplayException(seq, highestSeq);
        byte kind = payload[8];
        byte[] nonce = slice(payload, 9, 12);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE,
                new javax.crypto.spec.SecretKeySpec(key, "AES"),
                new GCMParameterSpec(128, nonce));
        c.updateAAD(frameAad(direction, kind, seq));
        byte[] plain = c.doFinal(payload, 21, payload.length - 21);
        if (plain.length == 0 || plain[0] != kind) {
            throw new IllegalArgumentException("frame kind mismatch");
        }
        return new V1Frame(seq, plain);
    }

    static byte[] decrypt(byte[] key, byte[] payload) throws Exception {
        if (key == null || key.length != 32 || payload == null
                || payload.length < 12 + 16) {
            throw new IllegalArgumentException("short frame");
        }
        byte[] nonce = slice(payload, 0, 12);
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.DECRYPT_MODE,
                new javax.crypto.spec.SecretKeySpec(key, "AES"),
                new GCMParameterSpec(128, nonce));
        return c.doFinal(payload, 12, payload.length - 12);
    }

    static MessageDigest sha256Digest() {
        try { return MessageDigest.getInstance("SHA-256"); }
        catch (Exception e) { throw new IllegalStateException(e); }
    }

    static byte[] sha256(byte[] data) { return sha256Digest().digest(data); }

    static String hex(byte[] data) {
        StringBuilder sb = new StringBuilder(data.length * 2);
        for (byte b : data) sb.append(String.format(java.util.Locale.US, "%02x", b));
        return sb.toString();
    }
}
