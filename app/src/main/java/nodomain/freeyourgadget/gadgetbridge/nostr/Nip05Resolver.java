/*  Part of Gadgetbridge. Licensed under AGPLv3+. */
package nodomain.freeyourgadget.gadgetbridge.nostr;

import org.json.JSONException;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.UnsupportedEncodingException;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Resolves a recipient input to a 32-byte x-only public key. Accepts literal
 * keys (npub1... or 64-char hex) and NIP-05 identifiers (name@domain, _@domain
 * or a bare domain, which is treated as _@domain).
 *
 * For NIP-05, GETs https://domain/.well-known/nostr.json?name=name, reads the
 * names[name] entry (64-char hex pubkey) and validates it on secp256k1. Only
 * HTTPS is allowed, redirects to non-HTTPS URLs are rejected, the request has a
 * short timeout and the response body is capped at {@link #MAX_RESPONSE_BYTES}.
 */
public final class Nip05Resolver {
    public static final int MAX_RESPONSE_BYTES = 64 * 1024;
    public static final int TIMEOUT_MS = 5000;
    private static final int MAX_REDIRECTS = 3;

    private static final Pattern NAME_PATTERN = Pattern.compile("[A-Za-z0-9._-]+");
    private static final Pattern DOMAIN_PATTERN = Pattern.compile("[A-Za-z0-9.-]+");

    private static final HttpFetcher DEFAULT_FETCHER = new NetworkHttpFetcher();

    /**
     * Result of an HTTP GET, as returned by an injectable {@link HttpFetcher}.
     */
    public static final class HttpResponse {
        public final int statusCode;
        public final byte[] body;

        public HttpResponse(final int statusCode, final byte[] body) {
            this.statusCode = statusCode;
            this.body = body;
        }
    }

    /**
     * Minimal HTTP GET abstraction, injectable for unit tests.
     */
    public interface HttpFetcher {
        HttpResponse fetch(String url) throws IOException;
    }

    private static final class Identifier {
        final String input;
        final String name;
        final String domain;

        Identifier(final String input, final String name, final String domain) {
            this.input = input;
            this.name = name;
            this.domain = domain;
        }
    }

    private final HttpFetcher fetcher;

    public Nip05Resolver(final HttpFetcher fetcher) {
        this.fetcher = Objects.requireNonNull(fetcher, "fetcher");
    }

    /**
     * Resolves a configured recipient: npub1.../hex literals go through
     * {@link NostrKeys#parsePublicKey(String)}, everything else is treated as a
     * NIP-05 identifier.
     */
    public static byte[] resolveRecipient(final String input) {
        return resolveRecipient(input, DEFAULT_FETCHER);
    }

    public static byte[] resolveRecipient(final String input, final HttpFetcher fetcher) {
        if (input == null) {
            throw new IllegalArgumentException("public key is empty");
        }
        final String trimmed = input.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException("public key is empty");
        }
        if (!isNip05Input(trimmed)) {
            return NostrKeys.parsePublicKey(trimmed);
        }
        return new Nip05Resolver(fetcher).resolve(trimmed);
    }

    /**
     * True when the input is not an npub1... or 64-char hex literal and should
     * be resolved as a NIP-05 identifier.
     */
    static boolean isNip05Input(final String input) {
        if (input == null) {
            return false;
        }
        final String trimmed = input.trim();
        if (trimmed.isEmpty()) {
            return false;
        }
        if (trimmed.toLowerCase(Locale.US).startsWith("npub1") || Hex.isHex(trimmed, 64)) {
            return false;
        }
        return trimmed.indexOf('@') >= 0 || trimmed.indexOf('.') >= 0;
    }

    /**
     * Validates a NIP-05 identifier without performing any network request.
     */
    static void validateIdentifier(final String input) {
        parseIdentifier(input);
    }

    public byte[] resolve(final String input) {
        final Identifier identifier = parseIdentifier(input);
        final String url = buildUrl(identifier);
        final HttpResponse response;
        try {
            response = fetcher.fetch(url);
        } catch (IOException e) {
            throw new IllegalArgumentException(
                    "NIP-05 lookup failed for " + identifier.input + ": " + e.getMessage(), e);
        }
        if (response == null) {
            throw new IllegalArgumentException(
                    "NIP-05 lookup failed for " + identifier.input + ": empty response");
        }
        if (response.statusCode != 200) {
            throw new IllegalArgumentException(
                    "NIP-05 HTTP error " + response.statusCode + " for " + url);
        }
        final byte[] body = response.body != null ? response.body : new byte[0];
        if (body.length > MAX_RESPONSE_BYTES) {
            throw new IllegalArgumentException(
                    "NIP-05 response exceeds " + MAX_RESPONSE_BYTES + " bytes for " + identifier.input);
        }

        final JSONObject root;
        try {
            root = new JSONObject(new String(body, StandardCharsets.UTF_8));
        } catch (JSONException e) {
            throw new IllegalArgumentException(
                    "NIP-05 response is not valid JSON for " + identifier.input + ": " + e.getMessage(), e);
        }

        final JSONObject names = root.optJSONObject("names");
        if (names == null) {
            throw new IllegalArgumentException(
                    "NIP-05 response has no names object for " + identifier.input);
        }
        if (!names.has(identifier.name) || names.isNull(identifier.name)) {
            throw new IllegalArgumentException(
                    "NIP-05 name '" + identifier.name + "' not found for " + identifier.input);
        }
        final Object value = names.opt(identifier.name);
        if (!(value instanceof String)) {
            throw new IllegalArgumentException(
                    "NIP-05 public key for " + identifier.input + " is not a string");
        }
        final String pubkeyHex = ((String) value).trim();
        if (!Hex.isHex(pubkeyHex, 64)) {
            throw new IllegalArgumentException(
                    "NIP-05 public key for " + identifier.input + " is not 64-char hex");
        }
        try {
            return NostrKeys.parsePublicKey(pubkeyHex);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException(
                    "NIP-05 public key for " + identifier.input + " is invalid: " + e.getMessage(), e);
        }
    }

    private static Identifier parseIdentifier(final String input) {
        if (input == null) {
            throw new IllegalArgumentException("NIP-05 identifier is empty");
        }
        final String trimmed = input.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException("NIP-05 identifier is empty");
        }
        final int at = trimmed.indexOf('@');
        final String name;
        final String domain;
        if (at < 0) {
            // NIP-05 convention: a bare domain means the root identifier _@domain.
            name = "_";
            domain = trimmed;
        } else {
            if (at != trimmed.lastIndexOf('@')) {
                throw new IllegalArgumentException(
                        "invalid NIP-05 identifier '" + trimmed + "': expected name@domain");
            }
            name = trimmed.substring(0, at);
            domain = trimmed.substring(at + 1);
        }
        if (name.isEmpty() || !NAME_PATTERN.matcher(name).matches()) {
            throw new IllegalArgumentException(
                    "invalid NIP-05 name in '" + trimmed + "'");
        }
        if (domain.isEmpty() || domain.length() > 253
                || domain.startsWith(".") || domain.endsWith(".")
                || domain.contains("..") || !DOMAIN_PATTERN.matcher(domain).matches()) {
            throw new IllegalArgumentException(
                    "invalid NIP-05 domain in '" + trimmed + "'");
        }
        return new Identifier(trimmed, name, domain.toLowerCase(Locale.US));
    }

    private static String buildUrl(final Identifier identifier) {
        final String encodedName;
        try {
            encodedName = URLEncoder.encode(identifier.name, "UTF-8");
        } catch (UnsupportedEncodingException e) {
            throw new IllegalStateException(e);
        }
        return "https://" + identifier.domain + "/.well-known/nostr.json?name=" + encodedName;
    }

    /**
     * Resolves a redirect target relative to the current URL and rejects it if
     * it would leave HTTPS (in particular, any redirect to http://).
     */
    static URL resolveRedirect(final URL current, final String location) throws IOException {
        final URL next = new URL(current, location);
        if (!"https".equalsIgnoreCase(next.getProtocol())) {
            throw new IOException("NIP-05 redirect to non-HTTPS URL: " + next);
        }
        return next;
    }

    private static boolean isRedirect(final int statusCode) {
        return statusCode == 301 || statusCode == 302 || statusCode == 303
                || statusCode == 307 || statusCode == 308;
    }

    public static final class NetworkHttpFetcher implements HttpFetcher {
        @Override
        public HttpResponse fetch(final String urlString) throws IOException {
            URL current = new URL(urlString);
            for (int redirect = 0; redirect <= MAX_REDIRECTS; redirect++) {
                if (!"https".equalsIgnoreCase(current.getProtocol())) {
                    throw new IOException("NIP-05 URL must use HTTPS: " + current);
                }
                final HttpURLConnection connection = (HttpURLConnection) current.openConnection();
                try {
                    connection.setInstanceFollowRedirects(false);
                    connection.setConnectTimeout(TIMEOUT_MS);
                    connection.setReadTimeout(TIMEOUT_MS);
                    connection.setRequestMethod("GET");
                    connection.setRequestProperty("Accept", "application/json");
                    final int statusCode = connection.getResponseCode();
                    if (isRedirect(statusCode)) {
                        if (redirect == MAX_REDIRECTS) {
                            throw new IOException("too many redirects for NIP-05 URL: " + urlString);
                        }
                        final String location = connection.getHeaderField("Location");
                        if (location == null || location.trim().isEmpty()) {
                            return new HttpResponse(statusCode, new byte[0]);
                        }
                        current = resolveRedirect(current, location.trim());
                        continue;
                    }
                    if (statusCode != 200) {
                        return new HttpResponse(statusCode, new byte[0]);
                    }
                    return new HttpResponse(statusCode, readLimited(connection.getInputStream()));
                } finally {
                    connection.disconnect();
                }
            }
            throw new IOException("too many redirects for NIP-05 URL: " + urlString);
        }

        private static byte[] readLimited(final InputStream input) throws IOException {
            try (InputStream in = input) {
                final ByteArrayOutputStream out = new ByteArrayOutputStream(MAX_RESPONSE_BYTES + 1);
                final byte[] buffer = new byte[128];
                while (out.size() <= MAX_RESPONSE_BYTES) {
                    final int remaining = MAX_RESPONSE_BYTES + 1 - out.size();
                    final int read = in.read(buffer, 0, Math.min(buffer.length, remaining));
                    if (read < 0) {
                        break;
                    }
                    out.write(buffer, 0, read);
                }
                return out.toByteArray();
            }
        }
    }
}
