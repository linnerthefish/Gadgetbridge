/*  Part of Gadgetbridge. Licensed under AGPLv3+. */
package nodomain.freeyourgadget.gadgetbridge.nostr;

import org.junit.Test;

import java.util.Arrays;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class NostrEventTest {

    @Test
    public void testEventIdSerializationMatchesNip01() {
        final String pubkey = "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
        final String content = "hello \"世界\"\nline\t\u0001end\\";
        final String id = Hex.encode(NostrEvent.computeId(
                pubkey,
                1700000000L,
                30079,
                Arrays.asList(
                        Arrays.asList("d", "gb-daily-2026-12-16"),
                        Arrays.asList("t", "gadgetbridge"),
                        Arrays.asList("client", "gadgetbridge")
                ),
                content));
        assertEquals("cc0f8fe416994591cb6b9c5bfe46295a904d88879b940eb3f27ce0f3231b9a88", id);
    }

    @Test
    public void testSignAndVerify() {
        final byte[] priv = new byte[32];
        priv[31] = 1;
        final NostrEvent event = new NostrEvent(1700000000L, 30079,
                Arrays.asList(Arrays.asList("d", "gb-daily-2026-12-16")),
                "encrypted-content-世界").sign(priv);
        assertEquals("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798", event.getPubkey());
        assertTrue(event.verify());
        final String json = event.toJson();
        assertTrue(json.contains("\"kind\":30079"));
        assertTrue(json.contains("\"sig\":\"" + event.getSig() + "\""));

        final NostrEvent tampered = new NostrEvent(1700000000L, 30079,
                Arrays.asList(Arrays.asList("d", "gb-daily-2026-12-16")),
                "tampered").sign(priv);
        assertTrue(tampered.verify());
        final NostrEvent copy = new NostrEvent(1700000001L, 30079,
                Arrays.asList(Arrays.asList("d", "gb-daily-2026-12-16")),
                "encrypted-content-世界").sign(priv);
        assertEquals(event.getPubkey(), copy.getPubkey());
        assertFalse(event.getId().equals(copy.getId()));
    }

    @Test
    public void testNip19NpubVector() {
        final byte[] pub = Hex.decode("3bf0c63fcb93463407af97a5e5ee64fa883d107ef9e558472c4eb9aaaefa459d");
        final String npub = Bech32.encode("npub", pub);
        assertEquals("npub180cvv07tjdrrgpa0j7j7tmnyl2yr6yr7l8j4s3evf6u64th6gkwsyjh6w6", npub);
        assertArrayEquals(pub, Bech32.decode("npub", npub));
        assertArrayEquals(pub, NostrKeys.parsePublicKey(npub));
        assertArrayEquals(pub, NostrKeys.parsePublicKey(Hex.encode(pub)));
    }

    @Test
    public void testNsecRoundtripAndDerivedNpub() {
        final byte[] priv = NostrKeys.generatePrivateKey();
        final String nsec = NostrKeys.nsecFromPrivateKey(priv);
        assertTrue(nsec.startsWith("nsec1"));
        assertArrayEquals(priv, NostrKeys.parsePrivateKey(nsec));
        assertArrayEquals(priv, NostrKeys.parsePrivateKey(Hex.encode(priv)));
        final String npub = NostrKeys.npubFromPrivateKey(priv);
        assertArrayEquals(Secp256k1.xOnlyPublicKey(priv), NostrKeys.parsePublicKey(npub));
    }

    @Test
    public void testInvalidKeysRejected() {
        try {
            NostrKeys.parsePrivateKey("nsec1invalid");
            fail("invalid nsec accepted");
        } catch (IllegalArgumentException expected) {
            // expected
        }
        try {
            NostrKeys.parsePublicKey("1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef");
            fail("off-curve pubkey accepted");
        } catch (IllegalArgumentException expected) {
            // expected
        }
        try {
            NostrKeys.parsePrivateKey("0000000000000000000000000000000000000000000000000000000000000000");
            fail("zero private key accepted");
        } catch (IllegalArgumentException expected) {
            // expected
        }
    }
}
