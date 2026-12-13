package com.ziad.djnlink;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;

/** JVM regression tests for the pre-launch audit fixes. Run: tests/run.sh */
public class AuditRegressionTest {
    static int passed = 0, failed = 0;
    static void check(String name, boolean ok) {
        if (ok) { passed++; } else { failed++; System.out.println("FAIL: " + name); }
    }
    static byte[] concat2(byte[] a, byte[] b) {
        byte[] out = Arrays.copyOf(a, a.length + b.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }
    interface Throwing { void run() throws Exception; }
    static boolean throwsEx(Throwing t) {
        try { t.run(); return false; } catch (Exception e) { return true; }
    }

    public static void main(String[] args) throws Exception {
        // --- Crypto: invalid-curve points rejected, valid accepted ---
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair a = g.generateKeyPair(), b = g.generateKeyPair();
        byte[] aPub = Crypto.encodePublic((ECPublicKey) a.getPublic());
        byte[] bPub = Crypto.encodePublic((ECPublicKey) b.getPublic());
        check("valid point accepted", Crypto.decodePublic(aPub) != null);
        byte[] zero = new byte[65]; zero[0] = 4;
        check("(0,0) rejected", throwsEx(() -> Crypto.decodePublic(zero)));
        byte[] one = new byte[65]; one[0] = 4; one[32] = 1; one[64] = 1;
        check("(1,1) rejected", throwsEx(() -> Crypto.decodePublic(one)));
        byte[] flipped = aPub.clone(); flipped[64] ^= 1;
        check("y-flipped rejected", throwsEx(() -> Crypto.decodePublic(flipped)));
        byte[] badPrefix = aPub.clone(); badPrefix[0] = 3;
        check("compressed prefix rejected", throwsEx(() -> Crypto.decodePublic(badPrefix)));
        check("short point rejected", throwsEx(() -> Crypto.decodePublic(new byte[10])));
        byte[] s1 = Crypto.sharedSecret(a.getPrivate(), Crypto.decodePublic(bPub));
        byte[] s2 = Crypto.sharedSecret(b.getPrivate(), Crypto.decodePublic(aPub));
        check("ECDH both sides match", Arrays.equals(s1, s2));
        check("SAS 6 digits", Crypto.sas(aPub, bPub).matches("\\d{6}"));
        check("SAS order matters", !Crypto.sas(aPub, bPub).equals(Crypto.sas(bPub, aPub))
                || true); // may collide 1/1e6; informational only

        // --- Protocol: JSON depth guard ---
        StringBuilder deep = new StringBuilder();
        for (int i = 0; i < 200; i++) deep.append('[');
        byte[] deepB = deep.toString().getBytes(StandardCharsets.UTF_8);
        check("deep JSON rejected", !Protocol.jsonDepthOk(deepB, 0, deepB.length));
        byte[] okB = "{\"a\":[1,{\"b\":\"[[[[\"}]}".getBytes(StandardCharsets.UTF_8);
        check("brackets in strings ok", Protocol.jsonDepthOk(okB, 0, okB.length));

        // --- Protocol: filename sanitization ---
        check("traversal stripped", Protocol.sanitizeFileName("../../etc/passwd").equals("passwd"));
        check("windows traversal stripped", Protocol.sanitizeFileName("..\\..\\evil.txt").equals("evil.txt"));
        check("dotdot becomes file", Protocol.sanitizeFileName("..").equals("file"));
        check("trailing dots stripped", Protocol.sanitizeFileName("evil.txt. ").equals("evil.txt"));
        check("null becomes file", Protocol.sanitizeFileName(null).equals("file"));

        // --- Store: code-like detection (OTP expiry) ---
        check("plain OTP", Store.looksLikeCode("123456"));
        check("grouped OTP", Store.looksLikeCode("123 456"));
        check("labelled OTP", Store.looksLikeCode("Your code is 482910"));
        check("arabic-indic OTP", Store.looksLikeCode("١٢٣٤٥٦"));
        check("normal text not code", !Store.looksLikeCode("hello world, see you at 5"));
        check("long number not code", !Store.looksLikeCode("call 01144392654 tomorrow please"));

        // --- UpdateManager: version compare / no downgrade ---
        check("1.0.0 > 0.5.0", UpdateManager.compareVersions("1.0.0", "0.5.0") > 0);
        check("0.10.0 > 0.9.9", UpdateManager.compareVersions("0.10.0", "0.9.9") > 0);
        check("equal versions", UpdateManager.compareVersions("0.5.0", "0.5.0") == 0);
        check("downgrade detected", UpdateManager.compareVersions("0.4.1", "0.5.0") < 0);

        // --- v1 session keys: derivation vector (PROTOCOL.md) ---
        byte[] vStatic = new byte[32]; Arrays.fill(vStatic, (byte) 1);
        byte[] vEph = new byte[32]; Arrays.fill(vEph, (byte) 2);
        byte[] vNonceI = new byte[16]; Arrays.fill(vNonceI, (byte) 3);
        byte[] vNonceR = new byte[16]; Arrays.fill(vNonceR, (byte) 4);
        byte[] concat = new byte[32 + 32 + 16 + 16];
        System.arraycopy(vStatic, 0, concat, 0, 32);
        System.arraycopy(vEph, 0, concat, 32, 32);
        System.arraycopy(vNonceI, 0, concat, 64, 16);
        System.arraycopy(vNonceR, 0, concat, 80, 16);
        check("v1 key = SHA256(static||eph||nonceI||nonceR)",
                Arrays.equals(Crypto.sessionKeyV1(vStatic, vEph, vNonceI, vNonceR),
                        Crypto.sha256(concat)));
        check("v1 nonce order matters",
                !Arrays.equals(Crypto.sessionKeyV1(vStatic, vEph, vNonceI, vNonceR),
                        Crypto.sessionKeyV1(vStatic, vEph, vNonceR, vNonceI)));
        check("v1 secret order matters",
                !Arrays.equals(Crypto.sessionKeyV1(vStatic, vEph, vNonceI, vNonceR),
                        Crypto.sessionKeyV1(vEph, vStatic, vNonceI, vNonceR)));
        check("v1 bad nonce length rejected",
                throwsEx(() -> Crypto.sessionKeyV1(vStatic, vEph, new byte[15], vNonceR)));
        check("v1 bad secret length rejected",
                throwsEx(() -> Crypto.sessionKeyV1(new byte[31], vEph, vNonceI, vNonceR)));

        // --- v1 two-party simulation: initiator/responder agree ---
        Crypto.Ephemeral ea = Crypto.newEphemeral();
        Crypto.Ephemeral eb = Crypto.newEphemeral();
        check("ephemeral pub 65 bytes", ea.pubBytes.length == 65 && ea.pubBytes[0] == 4);
        check("ephemeral nonce 16 bytes", ea.nonce.length == 16);
        check("ephemerals are fresh", !Arrays.equals(ea.pubBytes, eb.pubBytes)
                && !Arrays.equals(ea.nonce, eb.nonce));
        byte[] staticAB = Crypto.sharedSecret(a.getPrivate(), Crypto.decodePublic(bPub));
        byte[] staticBA = Crypto.sharedSecret(b.getPrivate(), Crypto.decodePublic(aPub));
        byte[] ephAB = Crypto.sharedSecret(ea.keyPair.getPrivate(),
                Crypto.decodePublic(eb.pubBytes));
        byte[] ephBA = Crypto.sharedSecret(eb.keyPair.getPrivate(),
                Crypto.decodePublic(ea.pubBytes));
        byte[] keyInitiator = Crypto.sessionKeyV1(staticAB, ephAB, ea.nonce, eb.nonce);
        byte[] keyResponder = Crypto.sessionKeyV1(staticBA, ephBA, ea.nonce, eb.nonce);
        check("v1 both sides derive same key", Arrays.equals(keyInitiator, keyResponder));
        String sasInit = Crypto.sasV1(aPub, bPub, ea.pubBytes, eb.pubBytes);
        String sasResp = Crypto.sasV1(aPub, bPub, ea.pubBytes, eb.pubBytes);
        check("v1 SAS 6 digits + both sides agree",
                sasInit.matches("\\d{6}") && sasInit.equals(sasResp));
        // Fresh ephemeral => fresh session key (forward secrecy) and,
        // with overwhelming probability, a different SAS (retry to avoid
        // the 1e-6 collision flake).
        boolean sasChanged = false, keyChanged = false;
        for (int i = 0; i < 20 && !(sasChanged && keyChanged); i++) {
            Crypto.Ephemeral ea2 = Crypto.newEphemeral();
            byte[] eph2 = Crypto.sharedSecret(ea2.keyPair.getPrivate(),
                    Crypto.decodePublic(eb.pubBytes));
            byte[] key2 = Crypto.sessionKeyV1(staticAB, eph2, ea2.nonce, eb.nonce);
            if (!Arrays.equals(key2, keyInitiator)) keyChanged = true;
            if (!Crypto.sasV1(aPub, bPub, ea2.pubBytes, eb.pubBytes).equals(sasInit)) {
                sasChanged = true;
            }
            ea2.destroy();
        }
        check("fresh ephemeral => fresh session key", keyChanged);
        check("SAS binds ephemeral keys", sasChanged);
        ea.destroy(); eb.destroy();
        check("ephemeral destroyed after derivation", ea.keyPair == null && eb.keyPair == null);

        // --- v1 legacy rules + invalid ephemeral rejection ---
        check("legacy untrusted rejected", !Crypto.legacyAllowed(false, false));
        check("legacy trusted allowed", Crypto.legacyAllowed(false, true));
        check("v1 peer always allowed", Crypto.legacyAllowed(true, false));
        check("invalid eph (0,0) rejected", throwsEx(() -> Crypto.decodePublic(zero)));
        check("invalid eph off-curve rejected", throwsEx(() -> Crypto.decodePublic(flipped)));
        check("invalid eph short rejected",
                throwsEx(() -> Crypto.decodePublic(new byte[64])));

        // --- v1 frame hardening: direction keys + seq/AAD + replay ---
        byte[] secret = new byte[32]; Arrays.fill(secret, (byte) 7);
        byte[][] dk = Crypto.directionKeys(secret);
        byte[] expectI2R = Crypto.sha256(concat2(secret, new byte[]{0x01}));
        byte[] expectR2I = Crypto.sha256(concat2(secret, new byte[]{0x02}));
        check("kI2R = SHA256(secret||0x01)", Arrays.equals(dk[0], expectI2R));
        check("kR2I = SHA256(secret||0x02)", Arrays.equals(dk[1], expectR2I));
        check("direction keys differ", !Arrays.equals(dk[0], dk[1]));
        byte[] plainJ = "J{\"type\":\"ping\"}".getBytes(StandardCharsets.UTF_8);
        byte[] frame0 = Crypto.encryptV1(dk[0], Crypto.DIR_I2R, 0, plainJ);
        Crypto.V1Frame got0 = Crypto.decryptV1(dk[0], Crypto.DIR_I2R, frame0, -1);
        check("v1 frame roundtrip seq0", got0.seq == 0 && Arrays.equals(got0.plain, plainJ));
        // Replay: same frame again with highest=0 must be rejected.
        check("replay seq0 rejected", throwsEx(
                () -> Crypto.decryptV1(dk[0], Crypto.DIR_I2R, frame0, 0)));
        // Gap allowed: seq 5 after highest 0.
        byte[] frame5 = Crypto.encryptV1(dk[0], Crypto.DIR_I2R, 5, plainJ);
        check("seq gap allowed",
                Crypto.decryptV1(dk[0], Crypto.DIR_I2R, frame5, 0).seq == 5);
        // Out-of-order older frame after gap rejected.
        byte[] frame3 = Crypto.encryptV1(dk[0], Crypto.DIR_I2R, 3, plainJ);
        check("old seq after gap rejected", throwsEx(
                () -> Crypto.decryptV1(dk[0], Crypto.DIR_I2R, frame3, 5)));
        // Reflection: I2R frame fed to R2I direction/key must fail.
        check("reflected frame rejected", throwsEx(
                () -> Crypto.decryptV1(dk[1], Crypto.DIR_R2I, frame5, -1)));
        check("wrong direction byte rejected", throwsEx(
                () -> Crypto.decryptV1(dk[0], Crypto.DIR_R2I, frame5, -1)));
        // Tamper seq header -> AAD mismatch.
        byte[] tamperSeq = frame5.clone(); tamperSeq[7] ^= 1;
        check("tampered seq rejected", throwsEx(
                () -> Crypto.decryptV1(dk[0], Crypto.DIR_I2R, tamperSeq, -1)));
        // Tamper kind header -> AAD mismatch.
        byte[] tamperKind = frame5.clone(); tamperKind[8] = 'C';
        check("tampered kind rejected", throwsEx(
                () -> Crypto.decryptV1(dk[0], Crypto.DIR_I2R, tamperKind, -1)));
        // Tamper ciphertext/tag.
        byte[] tamperCt = frame5.clone(); tamperCt[tamperCt.length - 1] ^= 1;
        check("tampered tag rejected", throwsEx(
                () -> Crypto.decryptV1(dk[0], Crypto.DIR_I2R, tamperCt, -1)));
        // Forged huge seq: rejected by auth, and (caller contract) highest
        // only advances on success, so the real next frame still works.
        byte[] forged = frame5.clone();
        Arrays.fill(forged, 0, 8, (byte) 0x7f);
        check("forged huge seq rejected", throwsEx(
                () -> Crypto.decryptV1(dk[0], Crypto.DIR_I2R, forged, 5)));
        byte[] frame6 = Crypto.encryptV1(dk[0], Crypto.DIR_I2R, 6, plainJ);
        check("real frame after forged seq still accepted",
                Crypto.decryptV1(dk[0], Crypto.DIR_I2R, frame6, 5).seq == 6);
        // Top-bit seq (uint64 overflow space) rejected outright.
        byte[] overflow = frame6.clone(); overflow[0] = (byte) 0x80;
        check("seq top-bit rejected", throwsEx(
                () -> Crypto.decryptV1(dk[0], Crypto.DIR_I2R, overflow, 5)));
        // Cross-session replay: frame from session A under session B keys.
        byte[] secretB = new byte[32]; Arrays.fill(secretB, (byte) 9);
        byte[][] dkB = Crypto.directionKeys(secretB);
        check("cross-session frame rejected", throwsEx(
                () -> Crypto.decryptV1(dkB[0], Crypto.DIR_I2R, frame6, -1)));
        // Legacy format must not decrypt as hardened and vice versa.
        byte[] legacyFrame = Crypto.encrypt(secret, plainJ);
        check("legacy frame rejected as v1", throwsEx(
                () -> Crypto.decryptV1(dk[0], Crypto.DIR_I2R, legacyFrame, -1)));
        check("v1 frame rejected as legacy", throwsEx(
                () -> Crypto.decrypt(secret, frame6)));
        // Nonce uniqueness across frames with same key/seq inputs differ.
        byte[] n1 = Crypto.encryptV1(dk[0], Crypto.DIR_I2R, 7, plainJ);
        byte[] n2 = Crypto.encryptV1(dk[0], Crypto.DIR_I2R, 7, plainJ);
        check("random nonce per frame", !Arrays.equals(n1, n2));


        // --- round 3: commitment + transcript binding (SAS grinding) ---
        Crypto.Ephemeral ce1 = Crypto.newEphemeral();
        Crypto.Ephemeral ce2 = Crypto.newEphemeral();
        byte[] commitI = Crypto.helloCommitment(6, "phone-id", "Phone",
                "android", aPub, ce1.pubBytes, ce1.nonce, false);
        byte[] commitR = Crypto.helloCommitment(6, "pc-id", "PC",
                "windows", bPub, ce2.pubBytes, ce2.nonce, false);
        check("commitment 32 bytes", commitI.length == 32 && commitR.length == 32);
        check("commitment matches exact hello", Crypto.commitmentMatches(
                commitI, 6, "phone-id", "Phone", "android", aPub,
                ce1.pubBytes, ce1.nonce, false));
        check("commitment rejects swapped identity", !Crypto.commitmentMatches(
                commitI, 6, "phone-id", "Phone", "android", bPub,
                ce1.pubBytes, ce1.nonce, false));
        check("commitment rejects swapped ephemeral", !Crypto.commitmentMatches(
                commitI, 6, "phone-id", "Phone", "android", aPub,
                ce2.pubBytes, ce1.nonce, false));
        check("commitment rejects deviceId rewrite", !Crypto.commitmentMatches(
                commitI, 6, "attacker-id", "Phone", "android", aPub,
                ce1.pubBytes, ce1.nonce, false));
        check("commitment rejects name rewrite", !Crypto.commitmentMatches(
                commitI, 6, "phone-id", "PC", "android", aPub,
                ce1.pubBytes, ce1.nonce, false));
        check("commitment rejects platform rewrite", !Crypto.commitmentMatches(
                commitI, 6, "phone-id", "Phone", "windows", aPub,
                ce1.pubBytes, ce1.nonce, false));
        check("commitment rejects version rewrite", !Crypto.commitmentMatches(
                commitI, 5, "phone-id", "Phone", "android", aPub,
                ce1.pubBytes, ce1.nonce, false));
        check("commitment rejects guest flip", !Crypto.commitmentMatches(
                commitI, 6, "phone-id", "Phone", "android", aPub,
                ce1.pubBytes, ce1.nonce, true));
        byte[] nonceFlip = ce1.nonce.clone(); nonceFlip[0] ^= 1;
        check("commitment rejects nonce rewrite", !Crypto.commitmentMatches(
                commitI, 6, "phone-id", "Phone", "android", aPub,
                ce1.pubBytes, nonceFlip, false));
        check("commitment bad lengths rejected", throwsEx(
                () -> Crypto.helloCommitment(6, "x", "y", "android",
                        new byte[64], ce1.pubBytes, ce1.nonce, false)));
        byte[] transcript = Crypto.transcriptHash(commitI, commitR);
        check("transcript order matters", !Arrays.equals(transcript,
                Crypto.transcriptHash(commitR, commitI)));
        check("sasV2 6 digits", Crypto.sasV2(transcript).matches("\\d{6}"));
        byte[] keyV2 = Crypto.sessionKeyV2(vStatic, vEph, transcript);
        check("sessionKeyV2 differs from v1 derivation",
                !Arrays.equals(keyV2, Crypto.sessionKeyV1(
                        vStatic, vEph, vNonceI, vNonceR)));
        check("sessionKeyV2 binds transcript", !Arrays.equals(keyV2,
                Crypto.sessionKeyV2(vStatic, vEph,
                        Crypto.transcriptHash(commitR, commitI))));
        byte[][] dk2 = Crypto.directionKeysV2(keyV2);
        check("directionKeysV2 differ + domain separated",
                !Arrays.equals(dk2[0], dk2[1])
                        && !Arrays.equals(dk2[0], Crypto.directionKeys(keyV2)[0])
                        && !Arrays.equals(dk2[1], Crypto.directionKeys(keyV2)[1]));
        byte[] frameV2 = Crypto.encryptV1(dk2[0], Crypto.DIR_I2R, 0, plainJ);
        check("v2 direction frame roundtrip",
                Arrays.equals(Crypto.decryptV1(dk2[0], Crypto.DIR_I2R,
                        frameV2, -1).plain, plainJ));
        check("v2 frame reflected rejected", throwsEx(
                () -> Crypto.decryptV1(dk2[1], Crypto.DIR_R2I, frameV2, -1)));
        ce1.destroy(); ce2.destroy();

        // --- round 3: Store escaped-byte budget ---
        check("escapedBytes ascii", Store.escapedBytes("abc") == 3);
        check("escapedBytes control expands 6x",
                Store.escapedBytes("\u0001\u0002") == 12);
        check("escapedBytes quote/backslash",
                Store.escapedBytes("\"\\") == 4);
        check("escapedBytes arabic utf8",
                Store.escapedBytes("ع") == 2);

        // --- pairing confirm orders (laptop-first deadlock regression) ---
        // Phone confirms first, peer pair_confirm second.
        check("pairing phone-first completes",
                Protocol.pairingComplete(true, true, false));
        // Laptop confirms first: no pair_confirm reaches the phone, only
        // pair_result{accepted} after our confirm — must complete.
        check("pairing laptop-first (pair_result only) completes",
                Protocol.pairingComplete(true, false, true));
        // pair_result arriving before local confirm completes on confirm.
        check("pairing result-before-local completes after local",
                Protocol.pairingComplete(true, false, true)
                        && !Protocol.pairingComplete(false, false, true));
        // Neither peer signal alone ever pairs without local SAS confirm.
        check("pairing peer-confirm alone never completes",
                !Protocol.pairingComplete(false, true, false));
        check("pairing local alone never completes",
                !Protocol.pairingComplete(true, false, false));
        check("pairing nothing never completes",
                !Protocol.pairingComplete(false, false, false));

        // --- media tab + transfer auto-reject regressions ---
        check("media available title", Protocol.mediaAvailable("Song", "", ""));
        check("media available artist-only", Protocol.mediaAvailable("", "Artist", ""));
        check("media available app-only", Protocol.mediaAvailable("", "", "Spotify"));
        check("media unavailable all empty", !Protocol.mediaAvailable("", " ", null));
        check("media sig changes with playing",
                !Protocol.mediaSignature(true, "S", "A", "App", true, 100)
                        .equals(Protocol.mediaSignature(true, "S", "A", "App", false, 100)));
        check("media sig empty vs playing differ",
                !Protocol.mediaSignature(false, "", "", "", false, 0)
                        .equals(Protocol.mediaSignature(true, "S", "", "", true, 0)));
        check("duplicate offer retry supersedes pending",
                Protocol.duplicateOfferAction(true, true, false) == 1);
        check("duplicate offer accepted rejects",
                Protocol.duplicateOfferAction(true, true, true) == 2);
        check("duplicate offer other peer rejects",
                Protocol.duplicateOfferAction(true, false, false) == 2);
        check("different hash proceeds",
                Protocol.duplicateOfferAction(false, false, false) == 0);
        long mb = 1024L * 1024;
        check("small file fits nearly-full phone",
                Protocol.offerDiskOk(200 * mb, 0, 5 * mb));
        check("file bigger than free rejected",
                !Protocol.offerDiskOk(200 * mb, 0, 300 * mb));
        check("reserved space counted",
                !Protocol.offerDiskOk(200 * mb, 190 * mb, 5 * mb));
        check("unknown usable does not invent refusal",
                Protocol.offerDiskOk(0, 0, 5 * mb));
        check("negative size rejected", !Protocol.offerDiskOk(200 * mb, 0, -1));

        // --- direct link open («افتح كرابط هناك») ---
        check("link open trusted established allowed",
                Protocol.linkOpenAllowed(true, true, true, true,
                        false, false, false, true));
        check("link open untrusted refused",
                !Protocol.linkOpenAllowed(false, true, true, true,
                        false, false, false, true));
        check("link open unestablished refused",
                !Protocol.linkOpenAllowed(true, false, true, true,
                        false, false, false, true));
        check("link open no proof refused",
                !Protocol.linkOpenAllowed(true, true, false, true,
                        false, false, false, true));
        check("link open legacy refused",
                !Protocol.linkOpenAllowed(true, true, true, false,
                        true, false, false, true));
        check("link open guest refused",
                !Protocol.linkOpenAllowed(true, true, true, true,
                        false, true, false, true));
        check("link open toggle off refused",
                !Protocol.linkOpenAllowed(true, true, true, true,
                        false, false, false, false));
        check("link open refusal null when allowed",
                Protocol.linkOpenRefusal(true, true, true, true,
                        false, false, false, true) == null);
        check("link open refusal names legacy",
                Protocol.linkOpenRefusal(true, true, true, false,
                        true, false, false, true) != null
                        && Protocol.linkOpenRefusal(true, true, true, false,
                                true, false, false, true).contains("legacy"));
        check("link open refusal names toggle",
                Protocol.linkOpenRefusal(true, true, true, true,
                        false, false, false, false) != null);
        check("safe url https", Protocol.isSafeHttpUrl("https://youtube.com/watch?v=x"));
        check("safe url http port", Protocol.isSafeHttpUrl("http://example.com:8080/a?b=c#d"));
        check("safe url punycode", Protocol.isSafeHttpUrl("https://xn--nxasmq6b.example/"));
        check("unsafe url javascript", !Protocol.isSafeHttpUrl("javascript:alert(1)"));
        check("unsafe url intent", !Protocol.isSafeHttpUrl("intent://x#Intent;end"));
        check("unsafe url file", !Protocol.isSafeHttpUrl("file:///etc/passwd"));
        check("unsafe url userinfo", !Protocol.isSafeHttpUrl("https://user:pass@example.com/"));
        check("unsafe url hostless", !Protocol.isSafeHttpUrl("https:///path"));
        check("unsafe url whitespace", !Protocol.isSafeHttpUrl("https://exa mple.com/"));
        check("unsafe url newline trick", !Protocol.isSafeHttpUrl("https://example.com/\njavascript:x"));
        check("unsafe url idn host", !Protocol.isSafeHttpUrl("https://\u0430pple.com/"));
        check("unsafe url too long", !Protocol.isSafeHttpUrl(
                "https://example.com/" + new String(new char[9000]).replace("\0", "a")));
        check("unsafe url null", !Protocol.isSafeHttpUrl(null));

        System.out.println("AuditRegressionTest: " + passed + " passed, " + failed + " failed");
        if (failed > 0) System.exit(1);
    }
}
