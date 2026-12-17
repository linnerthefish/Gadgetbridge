/*  Part of Gadgetbridge. Licensed under AGPLv3+. */
package nodomain.freeyourgadget.gadgetbridge.nostr;

import java.math.BigInteger;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Arrays;

/**
 * Minimal pure-Java secp256k1 implementation: BIP-340 x-only public keys,
 * Schnorr signatures and ECDH (x-coordinate only, as used by NIP-44).
 *
 * Big integers are used for simplicity. Performance is more than sufficient for
 * signing a handful of daily events.
 */
public final class Secp256k1 {
    public static final BigInteger P = new BigInteger(
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F", 16);
    public static final BigInteger N = new BigInteger(
            "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16);
    private static final BigInteger GX = new BigInteger(
            "79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798", 16);
    private static final BigInteger GY = new BigInteger(
            "483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8", 16);
    private static final BigInteger SEVEN = BigInteger.valueOf(7);
    private static final BigInteger TWO = BigInteger.valueOf(2);

    private static final Point G = new Point(GX, GY);
    private static final byte[] AUX_TAG = sha256("BIP0340/aux");
    private static final byte[] NONCE_TAG = sha256("BIP0340/nonce");
    private static final byte[] CHALLENGE_TAG = sha256("BIP0340/challenge");

    private Secp256k1() {
    }

    public static final class Point {
        public final BigInteger x;
        public final BigInteger y;

        Point(BigInteger x, BigInteger y) {
            this.x = x;
            this.y = y;
        }

        public boolean isInfinity() {
            return x == null;
        }

        static final Point INFINITY = new Point(null, null);
    }

    public static Point pointFromPrivate(byte[] priv32) {
        final BigInteger d = new BigInteger(1, priv32);
        if (d.signum() <= 0 || d.compareTo(N) >= 0) {
            throw new IllegalArgumentException("private key out of range");
        }
        return multiply(G, d);
    }

    /**
     * Returns the 32-byte x-only public key (BIP-340) for a 32-byte private key.
     */
    public static byte[] xOnlyPublicKey(byte[] priv32) {
        if (priv32 == null || priv32.length != 32) {
            throw new IllegalArgumentException("private key must be 32 bytes");
        }
        final Point p = pointFromPrivate(priv32);
        return to32(p.x);
    }

    /**
     * Lifts a 32-byte x-only public key to a point with even y, per BIP-340.
     *
     * @throws IllegalArgumentException if the x coordinate is not on the curve
     */
    public static Point liftX(byte[] xOnly32) {
        if (xOnly32 == null || xOnly32.length != 32) {
            throw new IllegalArgumentException("public key must be 32 bytes");
        }
        final BigInteger x = new BigInteger(1, xOnly32);
        if (x.compareTo(P) >= 0) {
            throw new IllegalArgumentException("public key x out of range");
        }
        final BigInteger c = x.pow(3).add(SEVEN).mod(P);
        // P == 3 (mod 4), so sqrt(c) = c^((P+1)/4) mod P
        BigInteger y = c.modPow(P.add(BigInteger.ONE).shiftRight(2), P);
        if (!y.multiply(y).mod(P).equals(c)) {
            throw new IllegalArgumentException("public key not on curve");
        }
        if (y.testBit(0)) {
            y = P.subtract(y);
        }
        return new Point(x, y);
    }

    /**
     * Computes the 32-byte x coordinate of priv * lift_x(pub), as required by NIP-44.
     */
    public static byte[] ecdhX(byte[] priv32, byte[] xOnlyPub32) {
        if (priv32 == null || priv32.length != 32) {
            throw new IllegalArgumentException("private key must be 32 bytes");
        }
        final BigInteger d = new BigInteger(1, priv32);
        if (d.signum() <= 0 || d.compareTo(N) >= 0) {
            throw new IllegalArgumentException("private key out of range");
        }
        final Point pub = liftX(xOnlyPub32);
        final Point shared = multiply(pub, d);
        if (shared.isInfinity()) {
            throw new IllegalArgumentException("invalid shared point");
        }
        return to32(shared.x);
    }

    /**
     * BIP-340 Schnorr signing.
     *
     * @param msg32    32-byte message hash
     * @param priv32   32-byte private key
     * @param auxRand32 optional 32-byte auxiliary randomness (zeros if null)
     * @return 64-byte signature (R.x || s)
     */
    public static byte[] signSchnorr(byte[] msg32, byte[] priv32, byte[] auxRand32) {
        if (msg32 == null) {
            throw new IllegalArgumentException("message is null");
        }
        if (priv32 == null || priv32.length != 32) {
            throw new IllegalArgumentException("private key must be 32 bytes");
        }
        final BigInteger d0 = new BigInteger(1, priv32);
        if (d0.signum() <= 0 || d0.compareTo(N) >= 0) {
            throw new IllegalArgumentException("private key out of range");
        }
        final Point pub = multiply(G, d0);
        final BigInteger d = pub.y.testBit(0) ? N.subtract(d0) : d0;
        final byte[] pubX = to32(pub.x);

        final byte[] aux = auxRand32 == null ? new byte[32] : auxRand32;
        if (aux.length != 32) {
            throw new IllegalArgumentException("aux randomness must be 32 bytes");
        }
        final byte[] dBytes = to32(d);
        final byte[] auxHash = taggedHash(AUX_TAG, aux);
        final byte[] t = new byte[32];
        for (int i = 0; i < 32; i++) {
            t[i] = (byte) (dBytes[i] ^ auxHash[i]);
        }

        final byte[] rand = taggedHash(NONCE_TAG, concat(t, pubX, msg32));
        BigInteger k0 = new BigInteger(1, rand).mod(N);
        if (k0.signum() == 0) {
            throw new IllegalStateException("nonce is zero");
        }
        final Point r = multiply(G, k0);
        final BigInteger k = r.y.testBit(0) ? N.subtract(k0) : k0;
        final byte[] rX = to32(r.x);

        final BigInteger e = new BigInteger(1, taggedHash(CHALLENGE_TAG, concat(rX, pubX, msg32))).mod(N);
        final BigInteger s = k.add(e.multiply(d)).mod(N);
        return concat(rX, to32(s));
    }

    /**
     * BIP-340 Schnorr verification. Returns false for any malformed input.
     */
    public static boolean verifySchnorr(byte[] msg32, byte[] xOnlyPub32, byte[] sig64) {
        if (msg32 == null || xOnlyPub32 == null || xOnlyPub32.length != 32
                || sig64 == null || sig64.length != 64) {
            return false;
        }
        final BigInteger r = new BigInteger(1, Arrays.copyOfRange(sig64, 0, 32));
        final BigInteger s = new BigInteger(1, Arrays.copyOfRange(sig64, 32, 64));
        if (r.compareTo(P) >= 0 || s.compareTo(N) >= 0) {
            return false;
        }
        final Point pub;
        try {
            pub = liftX(xOnlyPub32);
        } catch (IllegalArgumentException e) {
            return false;
        }
        final BigInteger e = new BigInteger(1,
                taggedHash(CHALLENGE_TAG, concat(Arrays.copyOfRange(sig64, 0, 32), xOnlyPub32, msg32))).mod(N);
        final Point eP = multiply(pub, e);
        final Point negEP = eP.isInfinity() ? Point.INFINITY : new Point(eP.x, P.subtract(eP.y).mod(P));
        final Point R = add(multiply(G, s), negEP);
        if (R.isInfinity() || R.y.testBit(0)) {
            return false;
        }
        return R.x.equals(r);
    }

    public static byte[] taggedHash(String tag, byte[]... msgs) {
        return taggedHash(sha256(tag), msgs);
    }

    private static byte[] taggedHash(byte[] tagHash, byte[]... msgs) {
        int len = tagHash.length * 2;
        for (byte[] m : msgs) {
            len += m.length;
        }
        final byte[] buf = new byte[len];
        int off = 0;
        System.arraycopy(tagHash, 0, buf, off, 32);
        off += 32;
        System.arraycopy(tagHash, 0, buf, off, 32);
        off += 32;
        for (byte[] m : msgs) {
            System.arraycopy(m, 0, buf, off, m.length);
            off += m.length;
        }
        return sha256(buf);
    }

    static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    static byte[] sha256(String utf8) {
        try {
            return sha256(utf8.getBytes("UTF-8"));
        } catch (java.io.UnsupportedEncodingException e) {
            throw new IllegalStateException(e);
        }
    }

    private static Point add(Point a, Point b) {
        if (a.isInfinity()) {
            return b;
        }
        if (b.isInfinity()) {
            return a;
        }
        if (a.x.equals(b.x)) {
            if (a.y.equals(b.y)) {
                return doublePoint(a);
            }
            return Point.INFINITY;
        }
        final BigInteger lambda = b.y.subtract(a.y).multiply(b.x.subtract(a.x).modInverse(P)).mod(P);
        final BigInteger x3 = lambda.multiply(lambda).subtract(a.x).subtract(b.x).mod(P);
        final BigInteger y3 = lambda.multiply(a.x.subtract(x3)).subtract(a.y).mod(P);
        return new Point(x3, y3);
    }

    private static Point doublePoint(Point a) {
        if (a.isInfinity() || a.y.signum() == 0) {
            return Point.INFINITY;
        }
        final BigInteger lambda = a.x.multiply(a.x).multiply(BigInteger.valueOf(3))
                .multiply(a.y.shiftLeft(1).modInverse(P)).mod(P);
        final BigInteger x3 = lambda.multiply(lambda).subtract(a.x.shiftLeft(1)).mod(P);
        final BigInteger y3 = lambda.multiply(a.x.subtract(x3)).subtract(a.y).mod(P);
        return new Point(x3, y3);
    }

    private static Point multiply(Point point, BigInteger scalar) {
        if (scalar.signum() == 0 || point.isInfinity()) {
            return Point.INFINITY;
        }
        Point result = Point.INFINITY;
        Point addend = point;
        for (int i = 0; i < scalar.bitLength(); i++) {
            if (scalar.testBit(i)) {
                result = add(result, addend);
            }
            addend = doublePoint(addend);
        }
        return result;
    }

    static byte[] to32(BigInteger v) {
        final byte[] raw = v.toByteArray();
        final byte[] out = new byte[32];
        if (raw.length == 32) {
            return raw;
        }
        if (raw.length > 32) {
            System.arraycopy(raw, raw.length - 32, out, 0, 32);
        } else {
            System.arraycopy(raw, 0, out, 32 - raw.length, raw.length);
        }
        return out;
    }

    static byte[] concat(byte[]... parts) {
        int len = 0;
        for (byte[] p : parts) {
            len += p.length;
        }
        final byte[] out = new byte[len];
        int off = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, out, off, p.length);
            off += p.length;
        }
        return out;
    }
}
