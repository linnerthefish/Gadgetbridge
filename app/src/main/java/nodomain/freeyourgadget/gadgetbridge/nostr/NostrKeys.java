/*  Part of Gadgetbridge. Licensed under AGPLv3+. */
package nodomain.freeyourgadget.gadgetbridge.nostr;

import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Locale;

/**
 * Parsing and encoding of Nostr keys (nsec/npub bech32 or 64-char hex).
 */
public final class NostrKeys {
    private NostrKeys() {
    }

    public static byte[] parsePrivateKey(String input) {
        if (input == null) {
            throw new IllegalArgumentException("private key is empty");
        }
        final String trimmed = input.trim();
        final byte[] key;
        if (trimmed.toLowerCase(Locale.US).startsWith("nsec1")) {
            key = Bech32.decode("nsec", trimmed);
        } else if (Hex.isHex(trimmed, 64)) {
            key = Hex.decode(trimmed);
        } else {
            throw new IllegalArgumentException("private key must be nsec1... or 64 hex characters");
        }
        if (key.length != 32) {
            throw new IllegalArgumentException("private key must be 32 bytes");
        }
        // validates range
        Secp256k1.xOnlyPublicKey(key);
        return key;
    }

    public static byte[] parsePublicKey(String input) {
        if (input == null) {
            throw new IllegalArgumentException("public key is empty");
        }
        final String trimmed = input.trim();
        final byte[] key;
        if (trimmed.toLowerCase(Locale.US).startsWith("npub1")) {
            key = Bech32.decode("npub", trimmed);
        } else if (Hex.isHex(trimmed, 64)) {
            key = Hex.decode(trimmed);
        } else {
            throw new IllegalArgumentException("public key must be npub1... or 64 hex characters");
        }
        if (key.length != 32) {
            throw new IllegalArgumentException("public key must be 32 bytes");
        }
        // validates that it is a point on the curve
        Secp256k1.liftX(key);
        return key;
    }

    public static String npubFromPrivateKey(byte[] priv32) {
        return Bech32.encode("npub", Secp256k1.xOnlyPublicKey(priv32));
    }

    public static String nsecFromPrivateKey(byte[] priv32) {
        return Bech32.encode("nsec", priv32);
    }

    public static byte[] generatePrivateKey() {
        final byte[] key = new byte[32];
        final SecureRandom random = new SecureRandom();
        while (true) {
            random.nextBytes(key);
            try {
                Secp256k1.xOnlyPublicKey(key);
                return key;
            } catch (IllegalArgumentException e) {
                // astronomically unlikely, retry
            }
        }
    }

    public static void wipe(byte[] key) {
        if (key != null) {
            Arrays.fill(key, (byte) 0);
        }
    }
}
