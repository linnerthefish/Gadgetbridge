/*  Part of Gadgetbridge. Licensed under AGPLv3+. */
package nodomain.freeyourgadget.gadgetbridge.nostr;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.ByteArrayOutputStream;
import java.io.Closeable;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Method;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.Charset;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * Minimal RFC 6455 WebSocket client (text frames only, ws:// and wss://),
 * with TLS SNI and hostname verification. Kept dependency-free on purpose.
 */
public final class WebSocketClient implements Closeable {
    private static final Logger LOG = LoggerFactory.getLogger(WebSocketClient.class);
    private static final Charset UTF8 = Charset.forName("UTF-8");
    private static final String WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    private static final int MAX_MESSAGE_SIZE = 8 * 1024 * 1024;

    private final String url;
    private final String host;
    private final int port;
    private final String path;
    private final boolean tls;
    private final String hostHeader;
    private Socket socket;
    private InputStream in;
    private OutputStream out;
    private final SecureRandom random = new SecureRandom();

    public WebSocketClient(String url) {
        this.url = url;
        try {
            final URI uri = new URI(url);
            final String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.US);
            if ("wss".equals(scheme) || "https".equals(scheme)) {
                tls = true;
            } else if ("ws".equals(scheme) || "http".equals(scheme)) {
                tls = false;
            } else {
                throw new IllegalArgumentException("unsupported websocket scheme: " + scheme);
            }
            host = uri.getHost();
            if (host == null || host.isEmpty()) {
                throw new IllegalArgumentException("missing host in relay url");
            }
            final int uriPort = uri.getPort();
            port = uriPort != -1 ? uriPort : (tls ? 443 : 80);
            String p = uri.getRawPath();
            if (p == null || p.isEmpty()) {
                p = "/";
            }
            if (uri.getRawQuery() != null) {
                p += "?" + uri.getRawQuery();
            }
            path = p;
            final boolean defaultPort = (tls && port == 443) || (!tls && port == 80);
            hostHeader = defaultPort ? host : host + ":" + port;
        } catch (java.net.URISyntaxException e) {
            throw new IllegalArgumentException("invalid relay url: " + url, e);
        }
    }

    public void connect(int connectTimeoutMs, int readTimeoutMs) throws IOException {
        Socket raw = new Socket();
        try {
            raw.connect(new InetSocketAddress(host, port), connectTimeoutMs);
            raw.setSoTimeout(readTimeoutMs);
            if (tls) {
                final SSLSocket ssl = (SSLSocket) ((SSLSocketFactory) SSLSocketFactory.getDefault())
                        .createSocket(raw, host, port, true);
                enableSni(ssl, host);
                ssl.setSoTimeout(readTimeoutMs);
                ssl.startHandshake();
                if (!verifyHostname(ssl.getSession(), host)) {
                    throw new IOException("TLS hostname verification failed for " + host);
                }
                socket = ssl;
            } else {
                socket = raw;
            }
        } catch (IOException e) {
            try {
                raw.close();
            } catch (IOException ignored) {
            }
            throw e;
        }
        in = new BufferedInputStream(socket.getInputStream());
        out = new BufferedOutputStream(socket.getOutputStream());
        handshake();
    }

    private static void enableSni(SSLSocket ssl, String host) {
        boolean changed = false;
        try {
            final SSLParameters params = ssl.getSSLParameters();
            try {
                final Class<?> sniClass = Class.forName("javax.net.ssl.SNIHostName");
                final Object sni = sniClass.getConstructor(String.class).newInstance(host);
                final Method setServerNames = SSLParameters.class.getMethod("setServerNames", java.util.List.class);
                setServerNames.invoke(params, Collections.singletonList(sni));
                changed = true;
            } catch (Throwable t) {
                // API < 24 has no SNI API
                LOG.debug("Unable to set TLS SNI for {}", host, t);
            }
            try {
                final Method setEndpointIdentification = SSLParameters.class
                        .getMethod("setEndpointIdentificationAlgorithm", String.class);
                setEndpointIdentification.invoke(params, "HTTPS");
                changed = true;
            } catch (Throwable t) {
                LOG.debug("Endpoint identification not available", t);
            }
            if (changed) {
                ssl.setSSLParameters(params);
            }
        } catch (Throwable t) {
            LOG.debug("Unable to configure TLS parameters for {}", host, t);
        }
    }

    /**
     * Verifies the peer certificate against the hostname (dNSName/iPAddress SANs with
     * single-label wildcard support, CN fallback) on all Android API levels.
     */
    static boolean verifyHostname(final SSLSession session, final String host) {
        try {
            final Certificate[] certs = session.getPeerCertificates();
            if (certs == null || certs.length == 0 || !(certs[0] instanceof X509Certificate)) {
                return false;
            }
            final X509Certificate cert = (X509Certificate) certs[0];
            final String normalizedHost = normalizeHost(host);
            final boolean ipLiteral = isIpLiteral(normalizedHost);
            boolean hasDns = false;
            final Collection<List<?>> sans = cert.getSubjectAlternativeNames();
            if (sans != null) {
                for (final List<?> san : sans) {
                    if (san == null || san.size() < 2) {
                        continue;
                    }
                    final int type = ((Number) san.get(0)).intValue();
                    final String value = String.valueOf(san.get(1));
                    if (!ipLiteral && type == 2) {
                        hasDns = true;
                        if (matchesHostname(normalizedHost, value)) {
                            return true;
                        }
                    } else if (ipLiteral && type == 7) {
                        if (normalizedHost.equalsIgnoreCase(normalizeHost(value))) {
                            return true;
                        }
                    }
                }
            }
            if (hasDns || ipLiteral) {
                return false;
            }
            final String dn = cert.getSubjectX500Principal().getName();
            for (final String part : dn.split(",")) {
                final String trimmed = part.trim();
                if (trimmed.regionMatches(true, 0, "CN=", 0, 3)) {
                    return matchesHostname(normalizedHost, trimmed.substring(3));
                }
            }
            return false;
        } catch (Exception e) {
            LOG.debug("Hostname verification error", e);
            return false;
        }
    }

    private static String normalizeHost(final String host) {
        String h = host == null ? "" : host.trim().toLowerCase(Locale.US);
        if (h.startsWith("[") && h.endsWith("]")) {
            h = h.substring(1, h.length() - 1);
        }
        if (h.endsWith(".")) {
            h = h.substring(0, h.length() - 1);
        }
        return h;
    }

    private static boolean isIpLiteral(final String host) {
        return host.indexOf(':') >= 0 || host.matches("^[0-9]{1,3}(\\.[0-9]{1,3}){3}$");
    }

    private static boolean matchesHostname(final String host, final String rawPattern) {
        if (host.isEmpty() || rawPattern == null) {
            return false;
        }
        String pattern = rawPattern.trim().toLowerCase(Locale.US);
        if (pattern.endsWith(".")) {
            pattern = pattern.substring(0, pattern.length() - 1);
        }
        if (pattern.isEmpty()) {
            return false;
        }
        if (pattern.startsWith("*.")) {
            final String suffix = pattern.substring(1); // includes leading dot
            if (host.length() <= suffix.length() || !host.endsWith(suffix)) {
                return false;
            }
            final String label = host.substring(0, host.length() - suffix.length());
            return !label.isEmpty() && label.indexOf('.') < 0;
        }
        return host.equals(pattern);
    }

    private void handshake() throws IOException {
        final byte[] keyBytes = new byte[16];
        random.nextBytes(keyBytes);
        final String key = Base64Codec.encode(keyBytes);
        final String request = "GET " + path + " HTTP/1.1\r\n"
                + "Host: " + hostHeader + "\r\n"
                + "Upgrade: websocket\r\n"
                + "Connection: Upgrade\r\n"
                + "Sec-WebSocket-Key: " + key + "\r\n"
                + "Sec-WebSocket-Version: 13\r\n"
                + "\r\n";
        out.write(request.getBytes(UTF8));
        out.flush();

        final ByteArrayOutputStream headerBytes = new ByteArrayOutputStream();
        int matched = 0;
        final byte[] endMarker = {'\r', '\n', '\r', '\n'};
        while (matched < 4) {
            final int b = in.read();
            if (b < 0) {
                throw new EOFException("connection closed during websocket handshake");
            }
            headerBytes.write(b);
            if (headerBytes.size() > 16384) {
                throw new IOException("websocket handshake response too large");
            }
            if (b == endMarker[matched]) {
                matched++;
            } else {
                matched = (b == endMarker[0]) ? 1 : 0;
            }
        }
        final String response = headerBytes.toString("ISO-8859-1");
        final String[] lines = response.split("\r\n");
        if (lines.length == 0 || !lines[0].contains(" 101")) {
            throw new IOException("websocket upgrade failed: " + (lines.length > 0 ? lines[0] : response));
        }
        final Map<String, String> headers = new HashMap<>();
        for (int i = 1; i < lines.length; i++) {
            final int colon = lines[i].indexOf(':');
            if (colon > 0) {
                headers.put(lines[i].substring(0, colon).trim().toLowerCase(Locale.US),
                        lines[i].substring(colon + 1).trim());
            }
        }
        final String accept = headers.get("sec-websocket-accept");
        final String expected;
        try {
            final MessageDigest sha1 = MessageDigest.getInstance("SHA-1");
            expected = Base64Codec.encode(sha1.digest((key + WS_GUID).getBytes(UTF8)));
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
        if (accept == null || !accept.equals(expected)) {
            throw new IOException("invalid Sec-WebSocket-Accept from relay");
        }
    }

    public void sendText(String text) throws IOException {
        sendFrame(0x1, text.getBytes(UTF8));
    }

    /**
     * Reads the next complete text message, handling ping/pong and close frames.
     * Returns null on a clean close frame.
     */
    public String readText(int timeoutMs) throws IOException {
        final ByteArrayOutputStream fragments = new ByteArrayOutputStream();
        boolean inFragment = false;
        socket.setSoTimeout(timeoutMs);
        while (true) {
            final int b0 = in.read();
            if (b0 < 0) {
                throw new EOFException("relay closed connection");
            }
            final int b1 = readByte();
            final boolean fin = (b0 & 0x80) != 0;
            final int opcode = b0 & 0x0f;
            final boolean masked = (b1 & 0x80) != 0;
            long payloadLen = b1 & 0x7f;
            if (payloadLen == 126) {
                payloadLen = ((long) readByte() << 8) | readByte();
            } else if (payloadLen == 127) {
                payloadLen = 0;
                for (int i = 0; i < 8; i++) {
                    payloadLen = (payloadLen << 8) | readByte();
                }
            }
            if (payloadLen < 0 || payloadLen > MAX_MESSAGE_SIZE) {
                throw new IOException("websocket frame too large: " + payloadLen);
            }
            final byte[] mask = new byte[4];
            if (masked) {
                readFully(mask, 0, 4);
            }
            final byte[] payload = new byte[(int) payloadLen];
            readFully(payload, 0, payload.length);
            if (masked) {
                for (int i = 0; i < payload.length; i++) {
                    payload[i] ^= mask[i & 3];
                }
            }
            if (opcode == 0x8) { // close
                try {
                    sendFrame(0x8, payload.length >= 2 ? new byte[]{payload[0], payload[1]} : new byte[0]);
                } catch (IOException ignored) {
                }
                return null;
            } else if (opcode == 0x9) { // ping
                sendFrame(0xA, payload);
            } else if (opcode == 0xA) { // pong
                // ignore
            } else if (opcode == 0x1 || opcode == 0x0) {
                if (opcode == 0x1 && inFragment) {
                    throw new IOException("unexpected new text frame during fragmentation");
                }
                if (fragments.size() + payload.length > MAX_MESSAGE_SIZE) {
                    throw new IOException("websocket message too large");
                }
                fragments.write(payload, 0, payload.length);
                inFragment = !fin;
                if (fin) {
                    return fragments.toString(UTF8.name());
                }
            } else if (opcode == 0x2) {
                // binary frames are not used by nostr; ignore
            } else {
                throw new IOException("unsupported websocket opcode: " + opcode);
            }
        }
    }

    private int readByte() throws IOException {
        final int b = in.read();
        if (b < 0) {
            throw new EOFException("relay closed connection");
        }
        return b;
    }

    private void readFully(byte[] buf, int off, int len) throws IOException {
        int read = 0;
        while (read < len) {
            final int n = in.read(buf, off + read, len - read);
            if (n < 0) {
                throw new EOFException("relay closed connection");
            }
            read += n;
        }
    }

    private void sendFrame(int opcode, byte[] payload) throws IOException {
        synchronized (this) {
            if (socket == null || socket.isClosed()) {
                throw new IOException("websocket not connected");
            }
            final byte[] mask = new byte[4];
            random.nextBytes(mask);
            final ByteArrayOutputStream frame = new ByteArrayOutputStream(payload.length + 14);
            frame.write(0x80 | (opcode & 0x0f));
            final int len = payload.length;
            if (len <= 125) {
                frame.write(0x80 | len);
            } else if (len <= 65535) {
                frame.write(0x80 | 126);
                frame.write((len >>> 8) & 0xff);
                frame.write(len & 0xff);
            } else {
                frame.write(0x80 | 127);
                for (int i = 7; i >= 0; i--) {
                    frame.write((int) (((long) len >>> (8 * i)) & 0xff));
                }
            }
            frame.write(mask, 0, 4);
            final byte[] masked = new byte[len];
            for (int i = 0; i < len; i++) {
                masked[i] = (byte) (payload[i] ^ mask[i & 3]);
            }
            frame.write(masked, 0, masked.length);
            out.write(frame.toByteArray());
            out.flush();
        }
    }

    @Override
    public void close() {
        try {
            if (socket != null && !socket.isClosed() && out != null) {
                sendFrame(0x8, new byte[]{0x03, (byte) 0xe8});
            }
        } catch (IOException ignored) {
        }
        try {
            if (socket != null) {
                socket.close();
            }
        } catch (IOException ignored) {
        }
        socket = null;
    }

    public boolean isConnected() {
        return socket != null && !socket.isClosed();
    }

    public String getUrl() {
        return url;
    }
}
