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
    public void responseBodyOver512BytesIsRejected() {
        final byte[] big = new byte[Nip05Resolver.MAX_RESPONSE_BYTES + 1];
        Arrays.fill(big, (byte) ' ');
        try {
            Nip05Resolver.resolveRecipient("bob@example.com",
                    url -> new Nip05Resolver.HttpResponse(200, big));
            fail("oversized response accepted");
        } catch (IllegalArgumentException e) {
            assertTrue(e.getMessage(), e.getMessage().contains("512"));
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
