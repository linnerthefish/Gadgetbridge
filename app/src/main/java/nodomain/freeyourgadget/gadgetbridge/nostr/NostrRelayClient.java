/*  Part of Gadgetbridge. Licensed under AGPLv3+. */
package nodomain.freeyourgadget.gadgetbridge.nostr;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonParser;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.Closeable;
import java.io.IOException;
import java.util.Arrays;

/**
 * Minimal Nostr relay client: publishes NIP-01 events, understands OK/NOTICE and
 * performs NIP-42 AUTH when the relay asks for it (e.g. private Haven relays).
 */
public final class NostrRelayClient implements Closeable {
    private static final Logger LOG = LoggerFactory.getLogger(NostrRelayClient.class);
    private static final long DEFAULT_DEADLINE_MS = 30000;

    private final String url;
    private final byte[] privateKey;
    private final String pubkeyHex;
    private WebSocketClient ws;
    private String challenge;
    private String authEventId;
    private boolean authenticated;
    private boolean authAttemptedForChallenge;

    public static class RelayException extends IOException {
        public RelayException(String message) {
            super(message);
        }
    }

    public NostrRelayClient(String url, byte[] privateKey) {
        this.url = url;
        this.privateKey = privateKey;
        this.pubkeyHex = Hex.encode(Secp256k1.xOnlyPublicKey(privateKey));
    }

    public void connect(int connectTimeoutMs, int readTimeoutMs) throws IOException {
        close();
        ws = new WebSocketClient(url);
        ws.connect(connectTimeoutMs, readTimeoutMs);
        // Some relays (e.g. private Haven instances with auth_required) send an AUTH
        // challenge immediately; pick it up and authenticate before publishing.
        drainInitialAuth(400);
    }

    private void drainInitialAuth(final long timeoutMs) {
        final long deadline = System.currentTimeMillis() + timeoutMs;
        while (System.currentTimeMillis() < deadline) {
            final String text;
            try {
                text = ws.readText((int) Math.max(1, deadline - System.currentTimeMillis()));
            } catch (java.net.SocketTimeoutException e) {
                return;
            } catch (IOException e) {
                LOG.debug("Error while waiting for initial AUTH challenge", e);
                return;
            }
            if (text == null) {
                return;
            }
            try {
                final JsonElement parsed = JsonParser.parseString(text);
                if (!parsed.isJsonArray()) {
                    continue;
                }
                final JsonArray message = parsed.getAsJsonArray();
                if (message.size() == 0) {
                    continue;
                }
                final String type = message.get(0).getAsString();
                if ("AUTH".equals(type) && message.size() >= 2) {
                    challenge = message.get(1).getAsString();
                    authAttemptedForChallenge = false;
                    sendAuthIfNeeded();
                } else if ("OK".equals(type) && message.size() >= 3) {
                    if (message.get(1).getAsString().equals(authEventId)) {
                        authenticated = message.get(2).getAsBoolean();
                    }
                }
            } catch (RuntimeException | IOException e) {
                LOG.debug("Ignoring message during initial AUTH drain", e);
            }
        }
    }

    public boolean isConnected() {
        return ws != null && ws.isConnected();
    }

    /**
     * Publishes an already signed event and blocks until the relay acknowledges it.
     *
     * @throws RelayException if the relay rejects the event or times out
     */
    public void publish(NostrEvent event, int readTimeoutMs) throws IOException {
        if (ws == null || !ws.isConnected()) {
            throw new IOException("not connected");
        }
        if (!pubkeyHex.equals(event.getPubkey())) {
            throw new IllegalArgumentException("event is signed by a different key");
        }
        final long deadline = System.currentTimeMillis() + DEFAULT_DEADLINE_MS;
        boolean resentAfterAuth = false;
        boolean resendPending = false;
        sendEvent(event);

        while (true) {
            final long remaining = deadline - System.currentTimeMillis();
            if (remaining <= 0) {
                throw new RelayException("timed out waiting for relay OK");
            }
            final int timeout = (int) Math.max(1, Math.min(readTimeoutMs, remaining));
            final String text;
            try {
                text = ws.readText(timeout);
            } catch (java.net.SocketTimeoutException e) {
                continue;
            }
            if (text == null) {
                throw new RelayException("relay closed connection");
            }

            final JsonArray message;
            try {
                final JsonElement parsed = JsonParser.parseString(text);
                if (!parsed.isJsonArray()) {
                    continue;
                }
                message = parsed.getAsJsonArray();
            } catch (RuntimeException e) {
                LOG.warn("Ignoring malformed relay message: {}", text);
                continue;
            }
            if (message.size() == 0) {
                continue;
            }
            final String type = message.get(0).getAsString();
            if ("AUTH".equals(type)) {
                if (message.size() >= 2) {
                    final String newChallenge = message.get(1).getAsString();
                    if (!newChallenge.equals(challenge)) {
                        challenge = newChallenge;
                        authAttemptedForChallenge = false;
                    }
                    sendAuthIfNeeded();
                }
            } else if ("OK".equals(type)) {
                if (message.size() < 3) {
                    continue;
                }
                final String id = message.get(1).getAsString();
                final boolean ok = message.get(2).getAsBoolean();
                final String reason = message.size() >= 4 && !message.get(3).isJsonNull()
                        ? message.get(3).getAsString() : "";
                if (id.equals(authEventId)) {
                    authenticated = ok;
                    if (!ok) {
                        LOG.warn("Relay AUTH rejected: {}", reason);
                    } else if (resendPending) {
                        resendPending = false;
                        sendEvent(event);
                    }
                    continue;
                }
                if (!id.equals(event.getId())) {
                    LOG.debug("Ignoring OK for unrelated event {}", id);
                    continue;
                }
                if (ok) {
                    return;
                }
                if (reason.startsWith("auth-required:") && !resentAfterAuth) {
                    resentAfterAuth = true;
                    resendPending = true;
                    if (challenge != null) {
                        sendAuthIfNeeded();
                    }
                    // otherwise wait for the AUTH message to arrive
                    continue;
                }
                throw new RelayException("relay rejected event: " + (reason.isEmpty() ? "unknown reason" : reason));
            } else if ("NOTICE".equals(type)) {
                final String notice = message.size() >= 2 ? message.get(1).getAsString() : "";
                LOG.warn("Relay notice: {}", notice);
            } else {
                LOG.debug("Ignoring relay message type {}", type);
            }
        }
    }

    private void sendEvent(NostrEvent event) throws IOException {
        ws.sendText("[\"EVENT\"," + event.toJson() + "]");
    }

    private void sendAuthIfNeeded() throws IOException {
        if (challenge == null || authAttemptedForChallenge) {
            return;
        }
        authAttemptedForChallenge = true;
        final NostrEvent authEvent = new NostrEvent(
                System.currentTimeMillis() / 1000L,
                22242,
                Arrays.asList(
                        Arrays.asList("relay", url),
                        Arrays.asList("challenge", challenge)
                ),
                ""
        ).sign(privateKey);
        authEventId = authEvent.getId();
        ws.sendText("[\"AUTH\"," + authEvent.toJson() + "]");
    }

    @Override
    public void close() {
        if (ws != null) {
            ws.close();
            ws = null;
        }
        challenge = null;
        authEventId = null;
        authenticated = false;
        authAttemptedForChallenge = false;
    }
}
