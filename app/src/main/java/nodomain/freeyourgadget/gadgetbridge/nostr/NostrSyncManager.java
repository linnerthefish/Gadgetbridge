/*  Part of Gadgetbridge. Licensed under AGPLv3+. */
package nodomain.freeyourgadget.gadgetbridge.nostr;

import android.content.Context;
import android.widget.Toast;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.TimeZone;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

import nodomain.freeyourgadget.gadgetbridge.GBApplication;
import nodomain.freeyourgadget.gadgetbridge.database.DBHandler;
import nodomain.freeyourgadget.gadgetbridge.util.GB;

/**
 * Builds one addressable, NIP-44 encrypted event per day from the local SQLite
 * database and publishes it to the configured Nostr relay.
 *
 * The local database remains the source of truth; events are only re-published
 * when the deterministic day payload changes.
 */
public final class NostrSyncManager {
    private static final Logger LOG = LoggerFactory.getLogger(NostrSyncManager.class);
    private static final ExecutorService EXECUTOR = Executors.newSingleThreadExecutor();
    private static final AtomicBoolean RUNNING = new AtomicBoolean(false);
    private static final int CONNECT_TIMEOUT_MS = 15000;
    private static final int READ_TIMEOUT_MS = 30000;

    private NostrSyncManager() {
    }

    public static final class SyncResult {
        public int published;
        public int unchanged;
        public int skippedEmpty;
        public int failed;
        public String error;
        public String lastError;

        public boolean ok() {
            return error == null && failed == 0;
        }

        public String summary() {
            if (error != null) {
                return error + (published > 0 ? " (published " + published + ")" : "");
            }
            final StringBuilder sb = new StringBuilder();
            sb.append("published ").append(published).append(", unchanged ").append(unchanged);
            if (skippedEmpty > 0) {
                sb.append(", empty ").append(skippedEmpty);
            }
            if (failed > 0) {
                sb.append(", failed ").append(failed);
                if (lastError != null) {
                    sb.append(" (").append(lastError).append(')');
                }
            }
            return sb.toString();
        }
    }

    private static final class Pending {
        final DailyHealthData data;
        final String payload;
        final String hash;

        Pending(DailyHealthData data, String payload, String hash) {
            this.data = data;
            this.payload = payload;
            this.hash = hash;
        }
    }

    public interface Callback {
        void onComplete(SyncResult result);
    }

    /**
     * Runs a sync on the background executor. Triggered syncs are ignored when
     * the feature is disabled; manual syncs always attempt to run.
     */
    public static void syncAsync(final Context context, final boolean manualFeedback) {
        syncAsync(context, manualFeedback, null);
    }

    public static void syncAsync(final Context context, final boolean manualFeedback, final Callback callback) {
        final Context app = context.getApplicationContext();
        EXECUTOR.submit(() -> {
            SyncResult result = null;
            try {
                if (!manualFeedback && !NostrSyncConfig.isEnabled()) {
                    LOG.debug("Nostr sync disabled, skipping");
                    return;
                }
                result = syncNow(app);
                LOG.info("Nostr sync finished: {}", result.summary());
                if (manualFeedback) {
                    GB.toast(app, "Nostr sync: " + result.summary(), Toast.LENGTH_LONG,
                            result.ok() ? GB.INFO : GB.ERROR);
                }
            } finally {
                if (callback != null) {
                    try {
                        callback.onComplete(result);
                    } catch (Exception e) {
                        LOG.warn("Nostr sync callback failed", e);
                    }
                }
            }
        });
    }

    /**
     * Synchronous sync (must not be called on the main thread).
     */
    public static SyncResult syncNow(final Context context) {
        final Context app = context.getApplicationContext();
        final SyncResult result = new SyncResult();
        if (!RUNNING.compareAndSet(false, true)) {
            result.error = "sync already in progress";
            return result;
        }
        try {
            runSync(app, result);
        } catch (Exception e) {
            LOG.error("Nostr sync failed", e);
            if (result.error == null) {
                result.error = e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
            }
        } finally {
            RUNNING.set(false);
            try {
                NostrSyncConfig.setLastSync(app, System.currentTimeMillis(), result.ok(), result.summary());
            } catch (Exception e) {
                LOG.warn("Failed to persist Nostr sync state", e);
            }
        }
        return result;
    }

    private static void runSync(final Context context, final SyncResult result) {
        byte[] privateKey = null;
        byte[] conversationKey = null;
        try {
            final String relay = NostrSyncConfig.getRelayUrl();
            if (!relay.startsWith("wss://") && !relay.startsWith("ws://")) {
                result.error = "relay url must start with wss://";
                return;
            }
            final String keyInput = NostrSyncConfig.getPrivateKeyInput();
            if (keyInput.isEmpty()) {
                result.error = "no private key configured";
                return;
            }
            try {
                privateKey = NostrKeys.parsePrivateKey(keyInput);
            } catch (IllegalArgumentException e) {
                result.error = "invalid private key: " + e.getMessage();
                return;
            }
            final byte[] encryptionPubkey;
            try {
                encryptionPubkey = NostrSyncConfig.getEncryptionPubkey(privateKey);
            } catch (IllegalArgumentException e) {
                result.error = "invalid recipient public key: " + e.getMessage();
                return;
            }
            final int kind = NostrSyncConfig.getKind();
            if (kind < 30000 || kind > 39999) {
                result.error = "event kind must be an addressable kind (30000-39999)";
                return;
            }
            final String dTagPrefix = NostrSyncConfig.getDTagPrefix();
            final int days = NostrSyncConfig.getDays();
            conversationKey = Nip44.conversationKey(privateKey, encryptionPubkey);

            final List<DailyHealthData> daysData;
            try (DBHandler db = GBApplication.acquireDB()) {
                daysData = HealthDataCollector.collectDays(db, days, TimeZone.getDefault(), System.currentTimeMillis());
            } catch (Exception e) {
                LOG.error("Failed to read Gadgetbridge database", e);
                result.error = "failed to read database: " + e.getMessage();
                return;
            }

            final Map<String, String> publishedHashes = NostrSyncConfig.getPublishedHashes(context);
            final List<Pending> pending = new ArrayList<>();
            for (final DailyHealthData data : daysData) {
                if (data == null) {
                    continue;
                }
                if (data.isEmpty()) {
                    result.skippedEmpty++;
                    continue;
                }
                final String payload = data.toJson();
                final String hash = Hex.encode(Secp256k1.sha256(HkdfSha256.utf8(payload)));
                if (hash.equals(publishedHashes.get(data.date))) {
                    result.unchanged++;
                    continue;
                }
                pending.add(new Pending(data, payload, hash));
            }

            if (pending.isEmpty()) {
                return;
            }

            final SecureRandom random = new SecureRandom();
            try (NostrRelayClient client = new NostrRelayClient(relay, privateKey)) {
                try {
                    client.connect(CONNECT_TIMEOUT_MS, READ_TIMEOUT_MS);
                } catch (IOException e) {
                    result.error = "relay connection failed: " + e.getMessage();
                    return;
                }
                for (int i = 0; i < pending.size(); i++) {
                    final Pending p = pending.get(i);
                    final byte[] nonce = new byte[32];
                    random.nextBytes(nonce);
                    final String ciphertext = Nip44.encrypt(p.payload, conversationKey, nonce);
                    final List<List<String>> tags = new ArrayList<>();
                    tags.add(Arrays.asList("d", p.data.dTag(dTagPrefix)));
                    tags.add(Arrays.asList("t", "gadgetbridge"));
                    tags.add(Arrays.asList("client", "gadgetbridge"));
                    final NostrEvent event = new NostrEvent(
                            System.currentTimeMillis() / 1000L,
                            kind,
                            tags,
                            ciphertext
                    ).sign(privateKey);
                    try {
                        client.publish(event, READ_TIMEOUT_MS);
                        NostrSyncConfig.setPublishedHash(context, p.data.date, p.hash);
                        publishedHashes.put(p.data.date, p.hash);
                        result.published++;
                        LOG.info("Published daily health event for {} (id={})", p.data.date, event.getId());
                    } catch (NostrRelayClient.RelayException e) {
                        result.failed++;
                        result.lastError = p.data.date + ": " + e.getMessage();
                        LOG.warn("Relay rejected event for {}: {}", p.data.date, e.getMessage());
                    } catch (IOException e) {
                        result.failed += pending.size() - i;
                        result.error = "relay connection error: " + e.getMessage();
                        LOG.warn("Relay connection error while publishing {}", p.data.date, e);
                        break;
                    }
                }
            }
        } finally {
            NostrKeys.wipe(privateKey);
            NostrKeys.wipe(conversationKey);
        }
    }
}
