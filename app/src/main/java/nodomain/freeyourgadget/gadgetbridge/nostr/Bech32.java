/*  Part of Gadgetbridge. Licensed under AGPLv3+. */
package nodomain.freeyourgadget.gadgetbridge.nostr;

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Bech32 (BIP-173, original checksum constant) codec for NIP-19 npub/nsec entities.
 */
public final class Bech32 {
    private static final String CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    private static final int[] GENERATOR = {0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3};
    private static final int BECH32_CONST = 1;

    private Bech32() {
    }

    public static String encode(String hrp, byte[] data8) {
        final byte[] data5 = convertBits(data8, 8, 5, true);
        final StringBuilder sb = new StringBuilder(hrp).append('1');
        for (byte b : data5) {
            sb.append(CHARSET.charAt(b & 0x1f));
        }
        final byte[] checksum = createChecksum(hrp, data5);
        for (byte b : checksum) {
            sb.append(CHARSET.charAt(b & 0x1f));
        }
        return sb.toString();
    }

    /**
     * Decodes a bech32 entity, returning the data bytes and verifying the expected HRP.
     */
    public static byte[] decode(String expectedHrp, String bech32) {
        if (bech32 == null || bech32.length() < 8 || bech32.length() > 90) {
            throw new IllegalArgumentException("invalid bech32 length");
        }
        boolean hasLower = false;
        boolean hasUpper = false;
        for (int i = 0; i < bech32.length(); i++) {
            final char c = bech32.charAt(i);
            if (c < 33 || c > 126) {
                throw new IllegalArgumentException("invalid bech32 character");
            }
            if (c >= 'a' && c <= 'z') {
                hasLower = true;
            }
            if (c >= 'A' && c <= 'Z') {
                hasUpper = true;
            }
        }
        if (hasLower && hasUpper) {
            throw new IllegalArgumentException("mixed case bech32");
        }
        final String lower = bech32.toLowerCase(Locale.US);
        final int sep = lower.lastIndexOf('1');
        if (sep < 1 || sep + 7 > lower.length()) {
            throw new IllegalArgumentException("invalid bech32 separator");
        }
        final String hrp = lower.substring(0, sep);
        if (!hrp.equals(expectedHrp)) {
            throw new IllegalArgumentException("unexpected bech32 prefix: " + hrp);
        }
        final byte[] data = new byte[lower.length() - sep - 1];
        for (int i = 0; i < data.length; i++) {
            final int v = CHARSET.indexOf(lower.charAt(sep + 1 + i));
            if (v < 0) {
                throw new IllegalArgumentException("invalid bech32 data character");
            }
            data[i] = (byte) v;
        }
        if (!verifyChecksum(hrp, data)) {
            throw new IllegalArgumentException("invalid bech32 checksum");
        }
        final byte[] payload = new byte[data.length - 6];
        System.arraycopy(data, 0, payload, 0, payload.length);
        return convertBits(payload, 5, 8, false);
    }

    private static byte[] convertBits(byte[] data, int fromBits, int toBits, boolean pad) {
        final int maxv = (1 << toBits) - 1;
        int acc = 0;
        int bits = 0;
        final List<Byte> out = new ArrayList<>();
        for (byte value : data) {
            final int v = value & 0xff;
            if ((v >>> fromBits) != 0) {
                throw new IllegalArgumentException("invalid data range");
            }
            acc = (acc << fromBits) | v;
            bits += fromBits;
            while (bits >= toBits) {
                bits -= toBits;
                out.add((byte) ((acc >>> bits) & maxv));
            }
        }
        if (pad) {
            if (bits > 0) {
                out.add((byte) ((acc << (toBits - bits)) & maxv));
            }
        } else if (bits >= fromBits || ((acc << (toBits - bits)) & maxv) != 0) {
            throw new IllegalArgumentException("invalid padding");
        }
        final byte[] result = new byte[out.size()];
        for (int i = 0; i < result.length; i++) {
            result[i] = out.get(i);
        }
        return result;
    }

    private static byte[] hrpExpand(String hrp) {
        final byte[] out = new byte[hrp.length() * 2 + 1];
        for (int i = 0; i < hrp.length(); i++) {
            out[i] = (byte) (hrp.charAt(i) >>> 5);
        }
        out[hrp.length()] = 0;
        for (int i = 0; i < hrp.length(); i++) {
            out[hrp.length() + 1 + i] = (byte) (hrp.charAt(i) & 31);
        }
        return out;
    }

    private static int polymod(byte[] values) {
        int chk = 1;
        for (byte value : values) {
            final int top = chk >>> 25;
            chk = ((chk & 0x1ffffff) << 5) ^ (value & 0xff);
            for (int i = 0; i < 5; i++) {
                if (((top >>> i) & 1) != 0) {
                    chk ^= GENERATOR[i];
                }
            }
        }
        return chk;
    }

    private static byte[] createChecksum(String hrp, byte[] data) {
        final byte[] hrpExp = hrpExpand(hrp);
        final ByteArrayOutputStream buf = new ByteArrayOutputStream();
        buf.write(hrpExp, 0, hrpExp.length);
        buf.write(data, 0, data.length);
        buf.write(new byte[6], 0, 6);
        final int mod = polymod(buf.toByteArray()) ^ BECH32_CONST;
        final byte[] out = new byte[6];
        for (int i = 0; i < 6; i++) {
            out[i] = (byte) ((mod >>> (5 * (5 - i))) & 31);
        }
        return out;
    }

    private static boolean verifyChecksum(String hrp, byte[] data) {
        final byte[] hrpExp = hrpExpand(hrp);
        final ByteArrayOutputStream buf = new ByteArrayOutputStream();
        buf.write(hrpExp, 0, hrpExp.length);
        buf.write(data, 0, data.length);
        return polymod(buf.toByteArray()) == BECH32_CONST;
    }
}
