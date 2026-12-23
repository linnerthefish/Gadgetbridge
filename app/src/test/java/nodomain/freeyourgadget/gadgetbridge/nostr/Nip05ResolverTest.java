/*  Part of Gadgetbridge. Licensed under AGPLv3+. */
package nodomain.freeyourgadget.gadgetbridge.nostr;

import org.junit.Test;

import java.io.IOException;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public class Nip05ResolverTest {
    private static final String PUBKEY =
            "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

    private static Nip05Resolver.HttpResponse response(final int status, final String body) {
        return new Nip05Resolver.HttpResponse(status, body.getBytes(StandardCharsets.UTF_8));
    }

    private static Nip05Resolver.HttpResponse namesResponse(final String name, final String pubkey) {
        return response(200, "{\"names\":{\"" + name + "\":\"" + pubkey + "\"}}");
    }

    private static String pubkeyFor(final int privateKeyByte) {
        final byte[] priv = new byte[32];
        priv[31] = (byte) privateKeyByte;
        return Hex.encode(Secp256k1.xOnlyPublicKey(priv));
    }

    /**
     * A 775-byte response shaped like a NIP-05 well-known document: names plus
     * per-pubkey relay lists and a top-level relay. The endpoint does not filter
     * by ?name=, so the whole document comes back.
     */
    private static String realShape775Response(final String alice, final String bob, final String carol, final String dave) {
        final StringBuilder json = new StringBuilder();
        json.append("{\"names\":{");
        json.append("\"alice\":\"").append(alice).append("\",");
        json.append("\"bob\":\"").append(bob).append("\",");
        json.append("\"carol\":\"").append(carol).append("\",");
        json.append("\"dave\":\"").append(dave).append("\"}");
        json.append(",\"relays\":{");
        json.append('"').append(alice).append("\":[\"wss://relay.example.org\"],");
        json.append('"').append(bob).append("\":[\"wss://chat.example.org\"],");
        json.append('"').append(carol).append("\":[\"wss://relay.example.org\",\"wss://chat.example.org\"],");
        json.append('"').append(dave).append("\":[\"wss://chat.example.org\"]");
        json.append("},\"relay\":\"wss://chat.example.org\"");
        while (json.length() < 774) {
            json.append(' ');
        }
        json.append('}');
        return json.toString();
    }

    @Test
    public void resolvesNameAtDomainOverHttps() {
        final AtomicReference<String> requestedUrl = new AtomicReference<>();
        final Nip05Resolver.HttpFetcher fetcher = url -> {
            requestedUrl.set(url);
            return namesResponse("bob", PUBKEY);
        };

        final byte[] key = Nip05Resolver.resolveRecipient("bob@example.com", fetcher);

        assertEquals("https://example.com/.well-known/nostr.json?name=bob", requestedUrl.get());
        assertEquals(PUBKEY, Hex.encode(key));
    }

    @Test
    public void resolvesUnderscoreAndBareDomainAsRootName() {
        final AtomicReference<String> requestedUrl = new AtomicReference<>();
        final Nip05Resolver.HttpFetcher fetcher = url -> {
            requestedUrl.set(url);
            return namesResponse("_", PUBKEY);
        };

        assertArrayEquals(Hex.decode(PUBKEY), Nip05Resolver.resolveRecipient("_@Example.COM", fetcher));
        assertEquals("https://example.com/.well-known/nostr.json?name=_", requestedUrl.get());

        requestedUrl.set(null);
        assertArrayEquals(Hex.decode(PUBKEY), Nip05Resolver.resolveRecipient("example.com", fetcher));
        assertEquals("https://example.com/.well-known/nostr.json?name=_", requestedUrl.get());
    }

    @Test
    public void npubAndHexStillWorkWithoutNetwork() {
        final AtomicBoolean fetched = new AtomicBoolean(false);
        final Nip05Resolver.HttpFetcher fetcher = url -> {
            fetched.set(true);
            return response(500, "");
        };
        final String npub = Bech32.encode("npub", Hex.decode(PUBKEY));

        assertArrayEquals(Hex.decode(PUBKEY), Nip05Resolver.resolveRecipient(npub, fetcher));
        assertArrayEquals(Hex.decode(PUBKEY), Nip05Resolver.resolveRecipient(PUBKEY, fetcher));
        assertFalse("literal keys must not trigger a NIP-05 fetch", fetched.get());
    }

    @Test
    public void httpErrorIncludesStatus() {
        try {
            Nip05Resolver.resolveRecipient("bob@example.com",
                    url -> response(404, "not found"));
            fail("HTTP error accepted");
        } catch (IllegalArgumentException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("HTTP error 404"));
        }
    }

    @Test
    public void invalidJsonIsRejectedWithReason() {
        try {
            Nip05Resolver.resolveRecipient("bob@example.com",
                    url -> response(200, "not json"));
            fail("invalid JSON accepted");
        } catch (IllegalArgumentException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("not valid JSON"));
        }
    }

    @Test
    public void missingNamesObjectAndMissingNameAreRejected() {
        try {
            Nip05Resolver.resolveRecipient("bob@example.com", url -> response(200, "{}"));
            fail("missing names accepted");
        } catch (IllegalArgumentException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("no names object"));
        }
        try {
            Nip05Resolver.resolveRecipient("bob@example.com",
                    url -> namesResponse("alice", PUBKEY));
            fail("missing name accepted");
        } catch (IllegalArgumentException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("'bob' not found"));
        }
        try {
            Nip05Resolver.resolveRecipient("bob@example.com",
                    url -> response(200, "{\"names\":{\"bob\":\"nope\"}}"));
            fail("invalid pubkey accepted");
        } catch (IllegalArgumentException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("64-char hex"));
        }
    }

    @Test
    public void responseBodyOverLimitIsRejected() {
        final byte[] big = new byte[Nip05Resolver.MAX_RESPONSE_BYTES + 1];
        Arrays.fill(big, (byte) ' ');
        try {
            Nip05Resolver.resolveRecipient("bob@example.com",
                    url -> new Nip05Resolver.HttpResponse(200, big));
            fail("oversized response accepted");
        } catch (IllegalArgumentException e) {
            assertTrue(e.getMessage(), e.getMessage().contains(String.valueOf(Nip05Resolver.MAX_RESPONSE_BYTES)));
        }
    }

    @Test
    public void parsesRealShape775ByteResponseWithRelays() {
        final String alice = pubkeyFor(1);
        final String bob = pubkeyFor(2);
        final String carol = pubkeyFor(3);
        final String dave = pubkeyFor(4);
        final String body = realShape775Response(alice, bob, carol, dave);
        assertEquals(775, body.getBytes(StandardCharsets.UTF_8).length);

        final AtomicReference<String> requestedUrl = new AtomicReference<>();
        final Nip05Resolver.HttpFetcher fetcher = url -> {
            requestedUrl.set(url);
            return response(200, body);
        };

        final byte[] key = Nip05Resolver.resolveRecipient("alice@example.org", fetcher);
        assertEquals("https://example.org/.well-known/nostr.json?name=alice", requestedUrl.get());
        assertEquals(alice, Hex.encode(key));

        try {
            Nip05Resolver.resolveRecipient("missing@example.org", fetcher);
            fail("missing name accepted");
        } catch (IllegalArgumentException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("'missing' not found"));
        }

        final String withNonHex = body.replace("\"alice\":\"" + alice + "\"", "\"alice\":\"not-hex\"");
        try {
            Nip05Resolver.resolveRecipient("alice@example.org", url -> response(200, withNonHex));
            fail("non-hex pubkey accepted");
        } catch (IllegalArgumentException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("64-char hex"));
        }
    }

    @Test
    public void networkFailureIncludesReason() {
        try {
            Nip05Resolver.resolveRecipient("bob@example.com", url -> {
                throw new IOException("connection refused");
            });
            fail("network failure accepted");
        } catch (IllegalArgumentException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("lookup failed"));
            assertTrue(e.getMessage(), e.getMessage().contains("connection refused"));
        }
    }

    @Test
    public void onlyHttpsRedirectsAreAllowed() throws Exception {
        final URL current = new URL("https://example.com/.well-known/nostr.json?name=bob");
        final URL next = Nip05Resolver.resolveRedirect(current, "https://cdn.example.com/nostr.json");
        assertEquals("https://cdn.example.com/nostr.json", next.toString());

        try {
            Nip05Resolver.resolveRedirect(current, "http://example.com/nostr.json");
            fail("redirect to http accepted");
        } catch (IOException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("non-HTTPS"));
        }
    }

    @Test
    public void malformedIdentifiersAreRejectedBeforeFetching() {
        final AtomicBoolean fetched = new AtomicBoolean(false);
        final Nip05Resolver.HttpFetcher fetcher = url -> {
            fetched.set(true);
            return namesResponse("bob", PUBKEY);
        };

        try {
            Nip05Resolver.resolveRecipient("bob@http://example.com", fetcher);
            fail("scheme in domain accepted");
        } catch (IllegalArgumentException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("invalid NIP-05 domain"));
        }
        try {
            Nip05Resolver.resolveRecipient("bob@", fetcher);
            fail("empty domain accepted");
        } catch (IllegalArgumentException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("invalid NIP-05 domain"));
        }
        try {
            Nip05Resolver.resolveRecipient("a@b@example.com", fetcher);
            fail("multiple @ accepted");
        } catch (IllegalArgumentException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("name@domain"));
        }
        assertFalse("malformed identifier must not trigger a fetch", fetched.get());
    }
}
