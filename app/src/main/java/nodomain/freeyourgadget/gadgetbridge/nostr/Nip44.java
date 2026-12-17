/*  Part of Gadgetbridge. Licensed under AGPLv3+. */
package nodomain.freeyourgadget.gadgetbridge.nostr;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.Charset;
import java.nio.charset.CodingErrorAction;

/**
 * NIP-44 version 2 encrypted payloads.
 */
public final class Nip44 {
    private static final byte VERSION_2 = 2;
    private static final int MIN_PLAINTEXT_SIZE = 1;
    private static final long MAX_PLAINTEXT_SIZE = 0xFFFFFFFFL;
    private static final int EXTENDED_PREFIX_THRESHOLD = 65536;
    private static final int NONCE_SIZE = 32;
    private static final int MAC_SIZE = 32;
    private static final int MIN_PAYLOAD_CHARS = 132;
    private static final int MIN_DECODED_BYTES = 99;
    private static final Charset UTF8 = Charset.forName("UTF-8");

    private Nip44() {
    }

    public static byte[] conversationKey(byte[] privateKeyA, byte[] xOnlyPublicKeyB) {
        final byte[] sharedX = Secp256k1.ecdhX(privateKeyA, xOnlyPublicKeyB);
        return HkdfSha256.extract(HkdfSha256.utf8("nip44-v2"), sharedX);
    }

    public static byte[] messageKeys(byte[] conversationKey, byte[] nonce32) {
        if (conversationKey == null || conversationKey.length != 32) {
            throw new IllegalArgumentException("conversation key must be 32 bytes");
        }
        if (nonce32 == null || nonce32.length != 32) {
            throw new IllegalArgumentException("nonce must be 32 bytes");
        }
        return HkdfSha256.expand(conversationKey, nonce32, 76);
    }

    public static String encrypt(String plaintext, byte[] conversationKey, byte[] nonce32) {
        if (plaintext == null) {
            throw new IllegalArgumentException("plaintext is null");
        }
        final byte[] unpadded;
        try {
            unpadded = plaintext.getBytes("UTF-8");
        } catch (java.io.UnsupportedEncodingException e) {
            throw new IllegalStateException(e);
        }
        if (unpadded.length < MIN_PLAINTEXT_SIZE || (unpadded.length & 0xFFFFFFFFL) > MAX_PLAINTEXT_SIZE) {
            throw new IllegalArgumentException("invalid plaintext length");
        }
        final byte[] keys = messageKeys(conversationKey, nonce32);
        final byte[] chachaKey = new byte[32];
        final byte[] chachaNonce = new byte[12];
        final byte[] hmacKey = new byte[32];
        System.arraycopy(keys, 0, chachaKey, 0, 32);
        System.arraycopy(keys, 32, chachaNonce, 0, 12);
        System.arraycopy(keys, 44, hmacKey, 0, 32);

        final byte[] padded = pad(unpadded);
        final byte[] ciphertext = ChaCha20.crypt(chachaKey, chachaNonce, padded);
        final byte[] macInput = Secp256k1.concat(nonce32, ciphertext);
        final byte[] mac = HkdfSha256.hmacSha256(hmacKey, macInput);
        final byte[] payload = new byte[1 + 32 + ciphertext.length + 32];
        payload[0] = VERSION_2;
        System.arraycopy(nonce32, 0, payload, 1, 32);
        System.arraycopy(ciphertext, 0, payload, 33, ciphertext.length);
        System.arraycopy(mac, 0, payload, 33 + ciphertext.length, 32);
        return Base64Codec.encode(payload);
    }

    public static String decrypt(String payload, byte[] conversationKey) {
        if (payload == null || payload.isEmpty()) {
            throw new IllegalArgumentException("unknown version");
        }
        if (payload.charAt(0) == '#') {
            throw new IllegalArgumentException("unknown version");
        }
        if (payload.length() < MIN_PAYLOAD_CHARS) {
            throw new IllegalArgumentException("invalid payload size");
        }
        final byte[] data = Base64Codec.decode(payload);
        if (data.length < MIN_DECODED_BYTES) {
            throw new IllegalArgumentException("invalid data size");
        }
        if ((data[0] & 0xff) != VERSION_2) {
            throw new IllegalArgumentException("unknown version");
        }
        final byte[] nonce = new byte[32];
        System.arraycopy(data, 1, nonce, 0, 32);
        final int ciphertextLen = data.length - 33 - MAC_SIZE;
        final byte[] ciphertext = new byte[ciphertextLen];
        System.arraycopy(data, 33, ciphertext, 0, ciphertextLen);
        final byte[] mac = new byte[MAC_SIZE];
        System.arraycopy(data, 33 + ciphertextLen, mac, 0, MAC_SIZE);

        final byte[] keys = messageKeys(conversationKey, nonce);
        final byte[] chachaKey = new byte[32];
        final byte[] chachaNonce = new byte[12];
        final byte[] hmacKey = new byte[32];
        System.arraycopy(keys, 0, chachaKey, 0, 32);
        System.arraycopy(keys, 32, chachaNonce, 0, 12);
        System.arraycopy(keys, 44, hmacKey, 0, 32);

        final byte[] calculatedMac = HkdfSha256.hmacSha256(hmacKey, Secp256k1.concat(nonce, ciphertext));
        if (!constantTimeEquals(calculatedMac, mac)) {
            throw new IllegalArgumentException("invalid MAC");
        }
        final byte[] padded = ChaCha20.crypt(chachaKey, chachaNonce, ciphertext);
        final byte[] unpadded = unpad(padded);
        return decodeUtf8(unpadded);
    }

    static int calcPaddedLen(int unpaddedLen) {
        if (unpaddedLen <= 0) {
            throw new IllegalArgumentException("invalid plaintext length");
        }
        if (unpaddedLen <= 32) {
            return 32;
        }
        final int nextPower = 1 << (32 - Integer.numberOfLeadingZeros(unpaddedLen - 1));
        final int chunk = nextPower <= 256 ? 32 : nextPower / 8;
        final long padded = (long) chunk * (((long) (unpaddedLen - 1) / chunk) + 1);
        if (padded > Integer.MAX_VALUE) {
            throw new IllegalArgumentException("plaintext too large");
        }
        return (int) padded;
    }

    private static byte[] pad(byte[] unpadded) {
        final int len = unpadded.length;
        final int paddedLen = calcPaddedLen(len);
        final int prefixLen = len >= EXTENDED_PREFIX_THRESHOLD ? 6 : 2;
        final byte[] padded = new byte[prefixLen + paddedLen];
        if (prefixLen == 6) {
            padded[0] = 0;
            padded[1] = 0;
            padded[2] = (byte) (len >>> 24);
            padded[3] = (byte) (len >>> 16);
            padded[4] = (byte) (len >>> 8);
            padded[5] = (byte) len;
        } else {
            padded[0] = (byte) (len >>> 8);
            padded[1] = (byte) len;
        }
        System.arraycopy(unpadded, 0, padded, prefixLen, len);
        return padded;
    }

    private static byte[] unpad(byte[] padded) {
        if (padded.length < 2) {
            throw new IllegalArgumentException("invalid padding");
        }
        final int firstTwo = ((padded[0] & 0xff) << 8) | (padded[1] & 0xff);
        final int unpaddedLen;
        final int prefixLen;
        if (firstTwo == 0) {
            if (padded.length < 6) {
                throw new IllegalArgumentException("invalid padding");
            }
            final long len = ((long) (padded[2] & 0xff) << 24)
                    | ((long) (padded[3] & 0xff) << 16)
                    | ((long) (padded[4] & 0xff) << 8)
                    | (long) (padded[5] & 0xff);
            if (len < EXTENDED_PREFIX_THRESHOLD || len > Integer.MAX_VALUE) {
                throw new IllegalArgumentException("invalid padding");
            }
            unpaddedLen = (int) len;
            prefixLen = 6;
        } else {
            unpaddedLen = firstTwo;
            prefixLen = 2;
        }
        if (unpaddedLen == 0) {
            throw new IllegalArgumentException("invalid padding");
        }
        if ((long) prefixLen + calcPaddedLen(unpaddedLen) != padded.length) {
            throw new IllegalArgumentException("invalid padding");
        }
        if (prefixLen + unpaddedLen > padded.length) {
            throw new IllegalArgumentException("invalid padding");
        }
        for (int i = prefixLen + unpaddedLen; i < padded.length; i++) {
            if (padded[i] != 0) {
                throw new IllegalArgumentException("invalid padding");
            }
        }
        final byte[] out = new byte[unpaddedLen];
        System.arraycopy(padded, prefixLen, out, 0, unpaddedLen);
        return out;
    }

    private static String decodeUtf8(byte[] bytes) {
        try {
            final CharBuffer decoded = UTF8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes));
            return decoded.toString();
        } catch (CharacterCodingException e) {
            throw new IllegalArgumentException("invalid UTF-8", e);
        }
    }

    private static boolean constantTimeEquals(byte[] a, byte[] b) {
        if (a.length != b.length) {
            return false;
        }
        int diff = 0;
        for (int i = 0; i < a.length; i++) {
            diff |= a[i] ^ b[i];
        }
        return diff == 0;
    }
}
