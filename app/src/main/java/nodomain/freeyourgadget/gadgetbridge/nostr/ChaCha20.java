/*  Part of Gadgetbridge. Licensed under AGPLv3+. */
package nodomain.freeyourgadget.gadgetbridge.nostr;

/**
 * ChaCha20 stream cipher (RFC 8439) with a 32-byte key and 12-byte nonce.
 * The block counter starts at 0, as required by NIP-44.
 */
final class ChaCha20 {
    private ChaCha20() {
    }

    static byte[] crypt(byte[] key, byte[] nonce12, byte[] data) {
        if (key == null || key.length != 32) {
            throw new IllegalArgumentException("key must be 32 bytes");
        }
        if (nonce12 == null || nonce12.length != 12) {
            throw new IllegalArgumentException("nonce must be 12 bytes");
        }
        final byte[] out = new byte[data.length];
        final int[] state = new int[16];
        state[0] = 0x61707865;
        state[1] = 0x3320646e;
        state[2] = 0x79622d32;
        state[3] = 0x6b206574;
        for (int i = 0; i < 8; i++) {
            state[4 + i] = littleEndianInt(key, i * 4);
        }
        state[12] = 0; // block counter
        state[13] = littleEndianInt(nonce12, 0);
        state[14] = littleEndianInt(nonce12, 4);
        state[15] = littleEndianInt(nonce12, 8);

        final int[] working = new int[16];
        int offset = 0;
        while (offset < data.length) {
            System.arraycopy(state, 0, working, 0, 16);
            for (int round = 0; round < 10; round++) {
                quarterRound(working, 0, 4, 8, 12);
                quarterRound(working, 1, 5, 9, 13);
                quarterRound(working, 2, 6, 10, 14);
                quarterRound(working, 3, 7, 11, 15);
                quarterRound(working, 0, 5, 10, 15);
                quarterRound(working, 1, 6, 11, 12);
                quarterRound(working, 2, 7, 8, 13);
                quarterRound(working, 3, 4, 9, 14);
            }
            for (int i = 0; i < 16; i++) {
                working[i] += state[i];
            }
            for (int w = 0; w < 16 && offset < data.length; w++) {
                final int word = working[w];
                for (int b = 0; b < 4 && offset < data.length; b++) {
                    out[offset] = (byte) (data[offset] ^ (word >>> (8 * b)));
                    offset++;
                }
            }
            state[12]++;
            if (state[12] == 0) {
                throw new IllegalStateException("message too long for ChaCha20 nonce");
            }
        }
        return out;
    }

    private static void quarterRound(int[] x, int a, int b, int c, int d) {
        x[a] += x[b];
        x[d] = Integer.rotateLeft(x[d] ^ x[a], 16);
        x[c] += x[d];
        x[b] = Integer.rotateLeft(x[b] ^ x[c], 12);
        x[a] += x[b];
        x[d] = Integer.rotateLeft(x[d] ^ x[a], 8);
        x[c] += x[d];
        x[b] = Integer.rotateLeft(x[b] ^ x[c], 7);
    }

    private static int littleEndianInt(byte[] b, int off) {
        return (b[off] & 0xff)
                | ((b[off + 1] & 0xff) << 8)
                | ((b[off + 2] & 0xff) << 16)
                | ((b[off + 3] & 0xff) << 24);
    }
}
