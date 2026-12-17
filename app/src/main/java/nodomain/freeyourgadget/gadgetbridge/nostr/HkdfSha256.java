/*  Part of Gadgetbridge. Licensed under AGPLv3+. */
package nodomain.freeyourgadget.gadgetbridge.nostr;

import java.io.UnsupportedEncodingException;
import java.security.GeneralSecurityException;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * HKDF (RFC 5869) with SHA-256.
 */
final class HkdfSha256 {
    private HkdfSha256() {
    }

    static byte[] extract(byte[] salt, byte[] ikm) {
        if (salt == null || salt.length == 0) {
            salt = new byte[32];
        }
        return hmacSha256(salt, ikm);
    }

    static byte[] expand(byte[] prk, byte[] info, int length) {
        if (length < 0 || length > 255 * 32) {
            throw new IllegalArgumentException("invalid output length");
        }
        if (info == null) {
            info = new byte[0];
        }
        final byte[] okm = new byte[length];
        byte[] t = new byte[0];
        int pos = 0;
        int counter = 1;
        while (pos < length) {
            final byte[] input = new byte[t.length + info.length + 1];
            System.arraycopy(t, 0, input, 0, t.length);
            System.arraycopy(info, 0, input, t.length, info.length);
            input[input.length - 1] = (byte) counter;
            t = hmacSha256(prk, input);
            final int toCopy = Math.min(t.length, length - pos);
            System.arraycopy(t, 0, okm, pos, toCopy);
            pos += toCopy;
            counter++;
        }
        return okm;
    }

    static byte[] hmacSha256(byte[] key, byte[] data) {
        try {
            final Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(data);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HmacSHA256 unavailable", e);
        }
    }

    static byte[] utf8(String s) {
        try {
            return s.getBytes("UTF-8");
        } catch (UnsupportedEncodingException e) {
            throw new IllegalStateException(e);
        }
    }
}
