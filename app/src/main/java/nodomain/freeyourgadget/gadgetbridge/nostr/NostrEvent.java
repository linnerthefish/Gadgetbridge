/*  Part of Gadgetbridge. Licensed under AGPLv3+. */
package nodomain.freeyourgadget.gadgetbridge.nostr;

import java.nio.charset.Charset;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * A NIP-01 Nostr event with BIP-340 id and signature.
 */
public final class NostrEvent {
    private static final Charset UTF8 = Charset.forName("UTF-8");

    public final long createdAt;
    public final int kind;
    public final List<List<String>> tags;
    public final String content;

    private String pubkey;
    private String id;
    private String sig;

    public NostrEvent(long createdAt, int kind, List<List<String>> tags, String content) {
        this.createdAt = createdAt;
        this.kind = kind;
        this.tags = new ArrayList<>();
        for (List<String> tag : tags) {
            this.tags.add(Collections.unmodifiableList(new ArrayList<>(tag)));
        }
        this.content = content != null ? content : "";
    }

    public String getPubkey() {
        return pubkey;
    }

    public String getId() {
        return id;
    }

    public String getSig() {
        return sig;
    }

    /**
     * Computes the event id per NIP-01: sha256 of
     * [0, pubkey, created_at, kind, tags, content].
     */
    public static byte[] computeId(String pubkeyHex, long createdAt, int kind,
                                   List<List<String>> tags, String content) {
        final StringBuilder sb = new StringBuilder();
        sb.append("[0,");
        sb.append(JsonUtil.quote(pubkeyHex));
        sb.append(',');
        sb.append(createdAt);
        sb.append(',');
        sb.append(kind);
        sb.append(',');
        sb.append(JsonUtil.tags(tags));
        sb.append(',');
        sb.append(JsonUtil.quote(content != null ? content : ""));
        sb.append(']');
        return Secp256k1.sha256(sb.toString().getBytes(UTF8));
    }

    /**
     * Signs this event with the given 32-byte private key.
     */
    public NostrEvent sign(byte[] privateKey32) {
        this.pubkey = Hex.encode(Secp256k1.xOnlyPublicKey(privateKey32));
        final byte[] idBytes = computeId(pubkey, createdAt, kind, tags, content);
        this.id = Hex.encode(idBytes);
        final byte[] aux = new byte[32];
        new SecureRandom().nextBytes(aux);
        this.sig = Hex.encode(Secp256k1.signSchnorr(idBytes, privateKey32, aux));
        return this;
    }

    public boolean verify() {
        if (pubkey == null || id == null || sig == null) {
            return false;
        }
        final byte[] idBytes = Hex.decode(id);
        final String expectedId = Hex.encode(computeId(pubkey, createdAt, kind, tags, content));
        return expectedId.equals(id)
                && Secp256k1.verifySchnorr(idBytes, Hex.decode(pubkey), Hex.decode(sig));
    }

    /**
     * Serializes the full signed event object.
     */
    public String toJson() {
        if (id == null || pubkey == null || sig == null) {
            throw new IllegalStateException("event is not signed");
        }
        return "{\"id\":" + JsonUtil.quote(id)
                + ",\"pubkey\":" + JsonUtil.quote(pubkey)
                + ",\"created_at\":" + createdAt
                + ",\"kind\":" + kind
                + ",\"tags\":" + JsonUtil.tags(tags)
                + ",\"content\":" + JsonUtil.quote(content)
                + ",\"sig\":" + JsonUtil.quote(sig) + "}";
    }
}
