/*  Part of Gadgetbridge. Licensed under AGPLv3+. */
package nodomain.freeyourgadget.gadgetbridge.nostr;

import org.junit.Test;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;

import static org.junit.Assert.assertEquals;

public class Secp256k1Test {

    @Test
    public void testBip340Vectors() throws Exception {
        try (InputStream in = Secp256k1Test.class.getResourceAsStream("/nostr/bip340.csv")) {
            if (in == null) {
                throw new IllegalStateException("missing bip340.csv");
            }
            final BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
            String line = reader.readLine(); // header
            int index = 0;
            while ((line = reader.readLine()) != null) {
                if (line.trim().isEmpty()) {
                    continue;
                }
                final String[] f = line.split(",", -1);
                final String sk = f[1];
                final String pk = f[2].toLowerCase();
                final String aux = f[3];
                final String msg = f[4].toLowerCase();
                final String sig = f[5].toLowerCase();
                final boolean expected = Boolean.parseBoolean(f[6]);
                final byte[] msgBytes = Hex.decode(msg);
                final byte[] pkBytes = Hex.decode(pk);
                final byte[] sigBytes = Hex.decode(sig);
                if (!sk.isEmpty()) {
                    final byte[] skBytes = Hex.decode(sk);
                    assertEquals("pubkey vector " + index, pk, Hex.encode(Secp256k1.xOnlyPublicKey(skBytes)));
                    final byte[] actualSig = Secp256k1.signSchnorr(msgBytes, skBytes, Hex.decode(aux));
                    assertEquals("signature vector " + index, sig, Hex.encode(actualSig));
                }
                assertEquals("verify vector " + index + " (" + f[7] + ")",
                        expected, Secp256k1.verifySchnorr(msgBytes, pkBytes, sigBytes));
                index++;
            }
            assertEquals(19, index);
        }
    }

    @Test(expected = IllegalArgumentException.class)
    public void testRejectZeroPrivateKey() {
        Secp256k1.xOnlyPublicKey(new byte[32]);
    }

    @Test(expected = IllegalArgumentException.class)
    public void testRejectOrderPrivateKey() {
        Secp256k1.xOnlyPublicKey(Secp256k1.N.toByteArray());
    }

    @Test(expected = IllegalArgumentException.class)
    public void testRejectPointNotOnCurve() {
        Secp256k1.liftX(Hex.decode("1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"));
    }
}
