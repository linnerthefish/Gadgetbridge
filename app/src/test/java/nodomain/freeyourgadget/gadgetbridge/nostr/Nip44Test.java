/*  Part of Gadgetbridge. Licensed under AGPLv3+. */
package nodomain.freeyourgadget.gadgetbridge.nostr;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Test;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class Nip44Test {

    private static JSONObject loadVectors() throws Exception {
        try (InputStream in = Nip44Test.class.getResourceAsStream("/nostr/nip44.vectors.json")) {
            if (in == null) {
                throw new IllegalStateException("missing nip44.vectors.json");
            }
            final ByteArrayOutputStream out = new ByteArrayOutputStream();
            final byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) >= 0) {
                out.write(buf, 0, n);
            }
            return new JSONObject(new String(out.toByteArray(), StandardCharsets.UTF_8));
        }
    }

    @Test
    public void testCalcPaddedLen() throws Exception {
        final JSONArray vectors = loadVectors().getJSONObject("v2").getJSONObject("valid")
                .getJSONArray("calc_padded_len");
        for (int i = 0; i < vectors.length(); i++) {
            final JSONArray v = vectors.getJSONArray(i);
            assertEquals("len " + v.getInt(0), v.getInt(1), Nip44.calcPaddedLen(v.getInt(0)));
        }
    }

    @Test
    public void testGetConversationKeyValid() throws Exception {
        final JSONArray vectors = loadVectors().getJSONObject("v2").getJSONObject("valid")
                .getJSONArray("get_conversation_key");
        for (int i = 0; i < vectors.length(); i++) {
            final JSONObject v = vectors.getJSONObject(i);
            final byte[] ck = Nip44.conversationKey(Hex.decode(v.getString("sec1")), Hex.decode(v.getString("pub2")));
            assertEquals(i + "", v.getString("conversation_key"), Hex.encode(ck));
        }
    }

    @Test
    public void testGetConversationKeyInvalid() throws Exception {
        final JSONArray vectors = loadVectors().getJSONObject("v2").getJSONObject("invalid")
                .getJSONArray("get_conversation_key");
        for (int i = 0; i < vectors.length(); i++) {
            final JSONObject v = vectors.getJSONObject(i);
            try {
                Nip44.conversationKey(Hex.decode(v.getString("sec1")), Hex.decode(v.getString("pub2")));
                fail("expected failure for: " + v.optString("note"));
            } catch (IllegalArgumentException expected) {
                // expected
            }
        }
    }

    @Test
    public void testGetMessageKeys() throws Exception {
        final JSONObject group = loadVectors().getJSONObject("v2").getJSONObject("valid")
                .getJSONObject("get_message_keys");
        final byte[] ck = Hex.decode(group.getString("conversation_key"));
        final JSONArray keys = group.getJSONArray("keys");
        for (int i = 0; i < keys.length(); i++) {
            final JSONObject k = keys.getJSONObject(i);
            final byte[] out = Nip44.messageKeys(ck, Hex.decode(k.getString("nonce")));
            assertEquals(76, out.length);
            assertEquals(k.getString("chacha_key"), Hex.encode(Arrays.copyOfRange(out, 0, 32)));
            assertEquals(k.getString("chacha_nonce"), Hex.encode(Arrays.copyOfRange(out, 32, 44)));
            assertEquals(k.getString("hmac_key"), Hex.encode(Arrays.copyOfRange(out, 44, 76)));
        }
    }

    @Test
    public void testEncryptDecryptVectors() throws Exception {
        final JSONObject v2 = loadVectors().getJSONObject("v2");
        final JSONArray vectors = v2.getJSONObject("valid").getJSONArray("encrypt_decrypt");
        for (int i = 0; i < vectors.length(); i++) {
            final JSONObject v = vectors.getJSONObject(i);
            final byte[] sec1 = Hex.decode(v.getString("sec1"));
            final byte[] sec2 = Hex.decode(v.getString("sec2"));
            final byte[] pub1 = Secp256k1.xOnlyPublicKey(sec1);
            final byte[] pub2 = Secp256k1.xOnlyPublicKey(sec2);
            final byte[] ck = Nip44.conversationKey(sec1, pub2);
            assertEquals("conv key " + i, v.getString("conversation_key"), Hex.encode(ck));
            assertArrayEquals(ck, Nip44.conversationKey(sec2, pub1));
            final byte[] nonce = Hex.decode(v.getString("nonce"));
            final String plaintext = v.getString("plaintext");
            final String payload = Nip44.encrypt(plaintext, ck, nonce);
            assertEquals("payload " + i, v.getString("payload"), payload);
            assertEquals("plaintext " + i, plaintext, Nip44.decrypt(payload, ck));
        }
    }

    @Test
    public void testInvalidDecrypt() throws Exception {
        final JSONArray vectors = loadVectors().getJSONObject("v2").getJSONObject("invalid")
                .getJSONArray("decrypt");
        for (int i = 0; i < vectors.length(); i++) {
            final JSONObject v = vectors.getJSONObject(i);
            try {
                Nip44.decrypt(v.getString("payload"), Hex.decode(v.getString("conversation_key")));
                fail("expected failure for: " + v.optString("note"));
            } catch (IllegalArgumentException expected) {
                // expected
            }
        }
    }

    @Test
    public void testEmptyPlaintextRejected() {
        final byte[] ck = new byte[32];
        final byte[] nonce = new byte[32];
        try {
            Nip44.encrypt("", ck, nonce);
            fail("empty plaintext must be rejected");
        } catch (IllegalArgumentException expected) {
            // expected
        }
    }

    @Test
    public void testExtendedPrefixVectors() throws Exception {
        final byte[] ck = Hex.decode("c41c775356fd92eadc63ff5a0dc1da211b268cbea22316767095b2871ea1412d");
        final byte[] nonce = Hex.decode("0000000000000000000000000000000000000000000000000000000000000001");
        final int[] lengths = {65535, 65536, 65537};
        final String[] payloadHashes = {
                "6d8c2810d1e870fbaa1f0a0937126cca837a15f9260e27060c331d70a3c0bc84",
                "b7b4edb36ba92e267d322d56d9aebc22e7fa96ff52e3c12adc07f07a43cbc616",
                "eeb7c7c5373894ea2c1547cfd3ccb15d5a0b2d619da852e5c79df792dcc9e435"
        };
        final byte[] allA = new byte[65537];
        Arrays.fill(allA, (byte) 'a');
        for (int i = 0; i < lengths.length; i++) {
            final String plaintext = new String(allA, 0, lengths[i], StandardCharsets.UTF_8);
            final String payload = Nip44.encrypt(plaintext, ck, nonce);
            final MessageDigest sha = MessageDigest.getInstance("SHA-256");
            assertEquals("payload hash " + lengths[i], payloadHashes[i],
                    Hex.encode(sha.digest(payload.getBytes(StandardCharsets.UTF_8))));
            assertEquals("roundtrip " + lengths[i], plaintext, Nip44.decrypt(payload, ck));
        }
    }

    @Test
    public void testRandomRoundtrip() {
        final byte[] privA = NostrKeys.generatePrivateKey();
        final byte[] privB = NostrKeys.generatePrivateKey();
        final byte[] ck = Nip44.conversationKey(privA, Secp256k1.xOnlyPublicKey(privB));
        final byte[] nonce = new byte[32];
        new java.security.SecureRandom().nextBytes(nonce);
        final String plaintext = "{\"steps\":1234,\"emoji\":\"🙈\"}";
        final String payload = Nip44.encrypt(plaintext, ck, nonce);
        assertTrue(payload.startsWith("A"));
        assertEquals(plaintext, Nip44.decrypt(payload, ck));
    }
}
