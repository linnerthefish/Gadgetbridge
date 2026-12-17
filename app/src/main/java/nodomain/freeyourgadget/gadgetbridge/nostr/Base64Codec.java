/*  Part of Gadgetbridge. Licensed under AGPLv3+. */
package nodomain.freeyourgadget.gadgetbridge.nostr;

/**
 * Strict RFC 4648 base64 (with padding) implementation that works on all Android API levels
 * (java.util.Base64 requires API 26).
 */
final class Base64Codec {
    private static final char[] ALPHABET =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".toCharArray();
    private static final int[] DECODE = new int[128];

    static {
        for (int i = 0; i < DECODE.length; i++) {
            DECODE[i] = -1;
        }
        for (int i = 0; i < ALPHABET.length; i++) {
            DECODE[ALPHABET[i]] = i;
        }
    }

    private Base64Codec() {
    }

    static String encode(byte[] data) {
        final StringBuilder sb = new StringBuilder(((data.length + 2) / 3) * 4);
        for (int i = 0; i < data.length; i += 3) {
            final int b0 = data[i] & 0xff;
            final int b1 = i + 1 < data.length ? data[i + 1] & 0xff : 0;
            final int b2 = i + 2 < data.length ? data[i + 2] & 0xff : 0;
            sb.append(ALPHABET[b0 >>> 2]);
            sb.append(ALPHABET[((b0 & 0x03) << 4) | (b1 >>> 4)]);
            sb.append(i + 1 < data.length ? ALPHABET[((b1 & 0x0f) << 2) | (b2 >>> 6)] : '=');
            sb.append(i + 2 < data.length ? ALPHABET[b2 & 0x3f] : '=');
        }
        return sb.toString();
    }

    static byte[] decode(String s) {
        if (s == null) {
            throw new IllegalArgumentException("base64 is null");
        }
        final int len = s.length();
        if ((len & 3) != 0) {
            throw new IllegalArgumentException("invalid base64 length");
        }
        int padding = 0;
        if (len > 0 && s.charAt(len - 1) == '=') {
            padding++;
            if (s.charAt(len - 2) == '=') {
                padding++;
            }
        }
        final byte[] out = new byte[(len / 4) * 3 - padding];
        int outPos = 0;
        for (int i = 0; i < len; i += 4) {
            final int c0 = decodeChar(s.charAt(i));
            final int c1 = decodeChar(s.charAt(i + 1));
            final boolean lastQuantum = i + 4 == len;
            final boolean pad2 = lastQuantum && s.charAt(i + 2) == '=';
            final boolean pad3 = lastQuantum && s.charAt(i + 3) == '=';
            if (pad2 && !pad3) {
                throw new IllegalArgumentException("invalid base64 padding");
            }
            final int c2 = pad2 ? 0 : decodeChar(s.charAt(i + 2));
            final int c3 = pad3 ? 0 : decodeChar(s.charAt(i + 3));
            if (c0 < 0 || c1 < 0 || c2 < 0 || c3 < 0) {
                throw new IllegalArgumentException("invalid base64 character");
            }
            if (lastQuantum) {
                if (pad2 && (c1 & 0x0f) != 0) {
                    throw new IllegalArgumentException("invalid base64 padding bits");
                }
                if (!pad2 && pad3 && (c2 & 0x03) != 0) {
                    throw new IllegalArgumentException("invalid base64 padding bits");
                }
            }
            out[outPos++] = (byte) ((c0 << 2) | (c1 >>> 4));
            if (!pad2) {
                out[outPos++] = (byte) (((c1 & 0x0f) << 4) | (c2 >>> 2));
            }
            if (!pad3) {
                out[outPos++] = (byte) (((c2 & 0x03) << 6) | c3);
            }
        }
        return out;
    }

    private static int decodeChar(char c) {
        if (c >= 128) {
            return -1;
        }
        return DECODE[c];
    }
}
