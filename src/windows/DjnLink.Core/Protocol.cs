using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace DjnLink.Core;

/// <summary>Wire constants from PROTOCOL.md (v6 commitment handshake;
/// direct pre-v6 hello only from an exact trusted peer). Do not change
/// without a protocol bump.</summary>
public static class Protocol
{
    public const int DiscoveryPort = 47231;
    public const int TcpPort = 47232;
    public const int MaxFrameBytes = 1024 * 1024;        // 1 MiB
    public const int MaxHelloBytes = 64 * 1024;          // 64 KiB
    public const int MaxChunkBytes = 256 * 1024;         // raw file bytes per C frame
    public const long DefaultSizeCapBytes = 4L * 1024 * 1024 * 1024; // 4 GiB
    public const string DiscoveryMagic = "DJNLINK1";
    public const int HelloVersion = 6;
    /// <summary>Hello version we reply with to a direct (no-commitment)
    /// pre-v6 hello from an exact trusted peer, with eph/nonce included.</summary>
    public const int LegacyDirectHelloVersion = 5;
}

/// <summary>
/// ECDH P-256 + session-key derivation + SAS + AES-256-GCM framing,
/// exactly as PROTOCOL.md specifies.
/// </summary>
public static class LinkCrypto
{
    /// <summary>65-byte uncompressed P-256 point (0x04 || X || Y).</summary>
    public static byte[] ExportPublicKey(ECDiffieHellman ecdh)
    {
        var p = ecdh.ExportParameters(false);
        var result = new byte[65];
        result[0] = 0x04;
        CopyPadded(p.Q.X!, result, 1);
        CopyPadded(p.Q.Y!, result, 33);
        return result;
    }

    private static void CopyPadded(byte[] src, byte[] dst, int offset)
    {
        // Coordinates are big-endian and may be shorter than 32 bytes.
        int pad = 32 - src.Length;
        if (pad < 0) throw new CryptographicException("P-256 coordinate too long");
        Buffer.BlockCopy(src, 0, dst, offset + pad, src.Length);
    }

    public static ECDiffieHellman ImportPublicKey(byte[] point)
    {
        if (point.Length != 65 || point[0] != 0x04)
            throw new CryptographicException("Public key is not a 65-byte uncompressed P-256 point");
        var p = new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint
            {
                X = point.AsSpan(1, 32).ToArray(),
                Y = point.AsSpan(33, 32).ToArray(),
            },
        };
        var ecdh = ECDiffieHellman.Create();
        ecdh.ImportParameters(p); // validates the point is on the curve
        return ecdh;
    }

    /// <summary>Raw shared secret = 32-byte X coordinate of the ECDH result.</summary>
    public static byte[] SharedSecret(ECDiffieHellman mine, byte[] peerPublicKey)
    {
        using var peer = ImportPublicKey(peerPublicKey);
        return mine.DeriveRawSecretAgreement(peer.PublicKey);
    }

    /// <summary>Legacy pre-v1 key: SHA-256(sharedSecret ||
    /// initiatorDeviceIdUtf8 || responderDeviceIdUtf8). Only for an
    /// already-trusted peer whose hello has no ephemeral key.</summary>
    public static byte[] SessionKey(byte[] sharedSecret, string clientDeviceId, string serverDeviceId)
    {
        var client = Encoding.UTF8.GetBytes(clientDeviceId);
        var server = Encoding.UTF8.GetBytes(serverDeviceId);
        var buf = new byte[sharedSecret.Length + client.Length + server.Length];
        Buffer.BlockCopy(sharedSecret, 0, buf, 0, sharedSecret.Length);
        Buffer.BlockCopy(client, 0, buf, sharedSecret.Length, client.Length);
        Buffer.BlockCopy(server, 0, buf, sharedSecret.Length + client.Length, server.Length);
        return SHA256.HashData(buf);
    }

    /// <summary>
    /// v1 forward-secret session key, exactly PROTOCOL.md:
    /// SHA-256(staticSecret || ephemeralSecret ||
    /// nonceInitiator || nonceResponder). Initiator opened the TCP
    /// connection. Fresh ephemeral keys + nonces make every reconnect
    /// derive a different key even between the same identity keys.
    /// </summary>
    public static byte[] ForwardSecretSessionKey(
        byte[] staticSecret, byte[] ephemeralSecret,
        byte[] nonceInitiator, byte[] nonceResponder)
    {
        if (staticSecret.Length != 32 || ephemeralSecret.Length != 32 ||
            nonceInitiator.Length != 16 || nonceResponder.Length != 16)
            throw new CryptographicException(
                "Forward-secret derivation needs 32/32/16/16-byte inputs");
        var buf = new byte[32 + 32 + 16 + 16];
        Buffer.BlockCopy(staticSecret, 0, buf, 0, 32);
        Buffer.BlockCopy(ephemeralSecret, 0, buf, 32, 32);
        Buffer.BlockCopy(nonceInitiator, 0, buf, 64, 16);
        Buffer.BlockCopy(nonceResponder, 0, buf, 80, 16);
        return SHA256.HashData(buf);
    }

    /// <summary>v1 SAS: first 3 bytes of SHA-256(initiatorIdentityPub ||
    /// responderIdentityPub || initiatorEphemeralPub ||
    /// responderEphemeralPub), big-endian mod 1,000,000, 6 digits.
    /// Binding the ephemeral keys into the SAS is what stops a MITM
    /// swapping them undetected.</summary>
    public static string SasV1(byte[] initiatorIdentityPub,
        byte[] responderIdentityPub, byte[] initiatorEphemeralPub,
        byte[] responderEphemeralPub)
    {
        var buf = new byte[initiatorIdentityPub.Length +
                           responderIdentityPub.Length +
                           initiatorEphemeralPub.Length +
                           responderEphemeralPub.Length];
        int offset = 0;
        foreach (var part in new[]
                 {
                     initiatorIdentityPub, responderIdentityPub,
                     initiatorEphemeralPub, responderEphemeralPub,
                 })
        {
            Buffer.BlockCopy(part, 0, buf, offset, part.Length);
            offset += part.Length;
        }
        var hash = SHA256.HashData(buf);
        int value = (hash[0] << 16 | hash[1] << 8 | hash[2]) % 1_000_000;
        return value.ToString("D6");
    }

    /// <summary>
    /// Legacy SAS: first 3 bytes of SHA-256(initiatorPub || responderPub)
    /// as big-endian integer
    /// mod 1,000,000, zero-padded to 6 digits.
    /// </summary>
    public static string Sas(byte[] clientPublicKey, byte[] serverPublicKey)
    {
        var buf = new byte[clientPublicKey.Length + serverPublicKey.Length];
        Buffer.BlockCopy(clientPublicKey, 0, buf, 0, clientPublicKey.Length);
        Buffer.BlockCopy(serverPublicKey, 0, buf, clientPublicKey.Length, serverPublicKey.Length);
        var hash = SHA256.HashData(buf);
        int value = (hash[0] << 16 | hash[1] << 8 | hash[2]) % 1_000_000;
        return value.ToString("D6");
    }

    // ------------------------------------------ v6 commitment handshake
    // Byte-exact with PROTOCOL.md «v6 commitment handshake» and the
    // Android Crypto.java mirror. Every variable field is length-prefixed
    // (uint32BE length || bytes) so field boundaries can never be shifted
    // to make two different hellos hash alike; every domain string ends
    // with a NUL byte. The commitment is exchanged BEFORE either hello is
    // revealed, so a MITM must commit to its keys on both legs before
    // learning either endpoint's and cannot grind a matching SAS offline.

    private static void AppendField(IncrementalHash hash, ReadOnlySpan<byte> field)
    {
        Span<byte> length = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(length, (uint)field.Length);
        hash.AppendData(length);
        hash.AppendData(field);
    }

    private static void AppendField(IncrementalHash hash, string? field) =>
        AppendField(hash, Encoding.UTF8.GetBytes(field ?? ""));

    private static IncrementalHash DomainHash(string domain)
    {
        var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        // Domain strings carry their trailing NUL in the literal.
        hash.AppendData(Encoding.UTF8.GetBytes(domain));
        return hash;
    }

    /// <summary>Commitment to a complete hello v6, sent before the hello
    /// itself: SHA-256("DJNLINK1-COMMIT\0" || int32BE version ||
    /// len-prefixed(deviceId, name, platform, identityPub, ephemeralPub,
    /// nonce) || guestByte). Guest send was removed, so the guest byte is
    /// always 0. String fields are the RAW hello values (no cleaning,
    /// casing, or canonicalization) or verification will not match.</summary>
    public static byte[] Commitment(int version, string deviceId, string name,
        string platform, byte[] identityPub, byte[] ephemeralPub, byte[] nonce)
    {
        if (identityPub.Length != 65 || ephemeralPub.Length != 65 ||
            nonce.Length != 16)
            throw new CryptographicException("Bad commitment material lengths");
        using var hash = DomainHash("DJNLINK1-COMMIT\0");
        Span<byte> versionBytes = stackalloc byte[4];
        BinaryPrimitives.WriteInt32BigEndian(versionBytes, version);
        hash.AppendData(versionBytes);
        AppendField(hash, deviceId);
        AppendField(hash, name);
        AppendField(hash, platform);
        AppendField(hash, identityPub);
        AppendField(hash, ephemeralPub);
        AppendField(hash, nonce);
        hash.AppendData(new byte[] { 0 }); // guest byte: always 0 now
        return hash.GetHashAndReset();
    }

    /// <summary>SHA-256("DJNLINK1-TRANSCRIPT\0" ||
    /// len-prefixed(initiatorCommit) || len-prefixed(responderCommit)).
    /// Initiator = the side that opened the TCP connection.</summary>
    public static byte[] Transcript(byte[] initiatorCommit, byte[] responderCommit)
    {
        if (initiatorCommit.Length != 32 || responderCommit.Length != 32)
            throw new CryptographicException("Bad transcript commitment lengths");
        using var hash = DomainHash("DJNLINK1-TRANSCRIPT\0");
        AppendField(hash, initiatorCommit);
        AppendField(hash, responderCommit);
        return hash.GetHashAndReset();
    }

    /// <summary>v6 session secret: SHA-256("DJNLINK1-KEY\0" ||
    /// len-prefixed(staticSecret) || len-prefixed(ephemeralSecret) ||
    /// len-prefixed(transcript)).</summary>
    public static byte[] SessionSecretV6(byte[] staticSecret,
        byte[] ephemeralSecret, byte[] transcript)
    {
        if (staticSecret.Length != 32 || ephemeralSecret.Length != 32 ||
            transcript.Length != 32)
            throw new CryptographicException("Bad v6 key material lengths");
        using var hash = DomainHash("DJNLINK1-KEY\0");
        AppendField(hash, staticSecret);
        AppendField(hash, ephemeralSecret);
        AppendField(hash, transcript);
        return hash.GetHashAndReset();
    }

    /// <summary>v6 SAS: first 3 bytes BE of SHA-256("DJNLINK1-SAS\0" ||
    /// len-prefixed(transcript)) mod 1,000,000, zero-padded 6 digits. The
    /// transcript binds both complete hellos, so the code the user
    /// compares covers identity+ephemeral keys, names, and nonces.</summary>
    public static string SasV6(byte[] transcript)
    {
        if (transcript.Length != 32)
            throw new CryptographicException("Bad transcript length");
        using var hash = DomainHash("DJNLINK1-SAS\0");
        AppendField(hash, transcript);
        var digest = hash.GetHashAndReset();
        int value = (digest[0] << 16 | digest[1] << 8 | digest[2]) % 1_000_000;
        return value.ToString("D6");
    }

    /// <summary>v6 direction key: SHA-256("DJNLINK1-DIR-I2R\0" or
    /// "DJNLINK1-DIR-R2I\0" || len-prefixed(sessionSecret)), selected by
    /// the same direction byte as <see cref="DirectionKey"/>. Frame wire
    /// format/AAD are unchanged from v1 frame hardening; only the key
    /// derivation is domain-separated.</summary>
    public static byte[] DirectionKeyV6(byte[] sessionSecret, byte direction)
    {
        if (sessionSecret.Length != 32 ||
            direction is not (DirectionInitiatorToResponder or
                              DirectionResponderToInitiator))
            throw new CryptographicException("Bad v6 direction-key inputs");
        using var hash = DomainHash(direction == DirectionInitiatorToResponder
            ? "DJNLINK1-DIR-I2R\0"
            : "DJNLINK1-DIR-R2I\0");
        AppendField(hash, sessionSecret);
        return hash.GetHashAndReset();
    }

    public static string Fingerprint(byte[] publicKey) =>
        Convert.ToHexString(SHA256.HashData(publicKey)).ToLowerInvariant();

    /// <summary>nonce(12) || ciphertext || tag(16).</summary>
    public static byte[] EncryptFrame(byte[] sessionKey, ReadOnlySpan<byte> plaintext)
    {
        // Legacy format: key repeats across sessions, nonce stays random.
        var nonce = RandomNumberGenerator.GetBytes(12);
        var output = new byte[12 + plaintext.Length + 16];
        nonce.CopyTo(output, 0);
        using var aes = new AesGcm(sessionKey, 16);
        aes.Encrypt(nonce, plaintext,
            output.AsSpan(12, plaintext.Length),
            output.AsSpan(12 + plaintext.Length, 16));
        return output;
    }

    public static byte[] DecryptFrame(byte[] sessionKey, ReadOnlySpan<byte> payload)
    {
        if (payload.Length < 12 + 16)
            throw new CryptographicException("Encrypted frame too short");
        var nonce = payload[..12];
        var cipher = payload[12..^16];
        var tag = payload[^16..];
        var plain = new byte[cipher.Length];
        using var aes = new AesGcm(sessionKey, 16);
        aes.Decrypt(nonce, cipher, tag, plain);
        return plain;
    }

    // ------------------------------------------------ v1 frame hardening
    // Direction-separated keys: kI2R = SHA-256(sessionSecret || 0x01),
    // kR2I = SHA-256(sessionSecret || 0x02). Initiator sends with kI2R,
    // responder with kR2I, so a reflected frame can never decrypt in the
    // opposite direction. Wire: seq(8 BE) || kind(1) || nonce(12) ||
    // ciphertext || tag(16); AAD = directionByte || kind || seq(8 BE)
    // (pinned wire order, PROTOCOL.md v1 frame hardening).
    // seq is per-direction, starts at 0, strictly increasing (gaps allowed
    // for droppable frames); receivers reject seq <= highest authenticated
    // seq seen. The kind byte is in the clear header (it is already the
    // first plaintext byte) so it can be bound into the AAD; decryption
    // verifies header kind == plaintext kind.

    public const byte DirectionInitiatorToResponder = 0x01;
    public const byte DirectionResponderToInitiator = 0x02;

    public static byte[] DirectionKey(byte[] sessionSecret, byte direction)
    {
        if (sessionSecret.Length != 32 ||
            direction is not (DirectionInitiatorToResponder or
                              DirectionResponderToInitiator))
            throw new CryptographicException("Bad direction-key inputs");
        var buf = new byte[33];
        Buffer.BlockCopy(sessionSecret, 0, buf, 0, 32);
        buf[32] = direction;
        return SHA256.HashData(buf);
    }

    private static byte[] FrameAad(byte direction, ulong seq, byte kind)
    {
        var aad = new byte[10];
        aad[0] = direction;
        aad[1] = kind;
        BinaryPrimitives.WriteUInt64BigEndian(aad.AsSpan(2, 8), seq);
        return aad;
    }

    public static byte[] EncryptFrameV1(byte[] directionKey, byte direction,
        ulong seq, ReadOnlySpan<byte> plaintext)
    {
        if (plaintext.Length == 0 || plaintext[0] is not ((byte)'J' or (byte)'C' or (byte)'V'))
            throw new CryptographicException("Unknown frame kind");
        // Deterministic seq-nonce: seq is unique per direction key, so
        // nonce reuse is impossible by construction (wire-compatible:
        // receivers accept the transmitted nonce as before).
        var nonce = new byte[12];
        BinaryPrimitives.WriteUInt64BigEndian(nonce.AsSpan(4, 8), seq);
        var output = new byte[8 + 1 + 12 + plaintext.Length + 16];
        BinaryPrimitives.WriteUInt64BigEndian(output.AsSpan(0, 8), seq);
        output[8] = plaintext[0];
        nonce.CopyTo(output, 9);
        using var aes = new AesGcm(directionKey, 16);
        aes.Encrypt(nonce, plaintext,
            output.AsSpan(21, plaintext.Length),
            output.AsSpan(21 + plaintext.Length, 16),
            FrameAad(direction, seq, plaintext[0]));
        return output;
    }

    /// <summary>Decrypt a v1 frame. Throws on any tampering: wrong
    /// direction key/AAD, altered seq/kind, or kind mismatch. The caller
    /// must only advance its highest-seq watermark AFTER this succeeds,
    /// so an attacker cannot poison the watermark with a forged high seq.</summary>
    public static byte[] DecryptFrameV1(byte[] directionKey, byte direction,
        ReadOnlySpan<byte> payload, out ulong seq)
    {
        seq = 0;
        if (payload.Length < 8 + 1 + 12 + 16 + 1)
            throw new CryptographicException("v1 frame too short");
        seq = BinaryPrimitives.ReadUInt64BigEndian(payload[..8]);
        if ((seq & (1UL << 63)) != 0)
            throw new CryptographicException("Frame seq high bit set");
        byte kind = payload[8];
        if (kind is not ((byte)'J' or (byte)'C' or (byte)'V'))
            throw new CryptographicException("Unknown frame kind");
        var nonce = payload[9..21];
        var cipher = payload[21..^16];
        var tag = payload[^16..];
        var plain = new byte[cipher.Length];
        using var aes = new AesGcm(directionKey, 16);
        aes.Decrypt(nonce, cipher, tag, plain, FrameAad(direction, seq, kind));
        if (plain.Length == 0 || plain[0] != kind)
            throw new CryptographicException("Frame kind mismatch");
        return plain;
    }
}

/// <summary>Per-direction receive watermark for v1 frames: accept only
/// seq greater than every authenticated seq seen so far.</summary>
public sealed class FrameSequence
{
    private long _highest = -1;
    private readonly object _lock = new();

    /// <returns>true when seq is fresh and the watermark advanced.</returns>
    public bool TryAccept(ulong seq)
    {
        if (seq > long.MaxValue) return false;
        lock (_lock)
        {
            if ((long)seq <= _highest) return false;
            if ((long)seq - _highest > 1_000_000) return false; // absurd jump
            _highest = (long)seq;
            return true;
        }
    }

    public long Highest { get { lock (_lock) return _highest; } }
}

/// <summary>4-byte big-endian length-prefixed frames.</summary>
public static class Framing
{
    public static async Task WriteFrameAsync(Stream stream, ReadOnlyMemory<byte> payload, CancellationToken ct)
    {
        var header = new byte[4];
        BinaryPrimitives.WriteInt32BigEndian(header, payload.Length);
        await stream.WriteAsync(header, ct).ConfigureAwait(false);
        await stream.WriteAsync(payload, ct).ConfigureAwait(false);
        await stream.FlushAsync(ct).ConfigureAwait(false);
    }

    /// <returns>null on clean EOF before a header.</returns>
    public static async Task<byte[]?> ReadFrameAsync(Stream stream, int maxBytes, CancellationToken ct)
    {
        var header = new byte[4];
        int read = await ReadExactAsync(stream, header, ct).ConfigureAwait(false);
        if (read == 0) return null;
        if (read < 4) throw new IOException("Connection closed inside frame header");
        int length = BinaryPrimitives.ReadInt32BigEndian(header);
        if (length < 0 || length > maxBytes)
            throw new IOException($"Frame length {length} exceeds limit {maxBytes}");
        var payload = new byte[length];
        read = await ReadExactAsync(stream, payload, ct).ConfigureAwait(false);
        if (read < length) throw new IOException("Connection closed inside frame payload");
        return payload;
    }

    private static async Task<int> ReadExactAsync(Stream stream, byte[] buffer, CancellationToken ct)
    {
        int total = 0;
        while (total < buffer.Length)
        {
            int n = await stream.ReadAsync(buffer.AsMemory(total), ct).ConfigureAwait(false);
            if (n == 0) break;
            total += n;
        }
        return total;
    }
}
