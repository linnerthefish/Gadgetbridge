/*  Part of Gadgetbridge. Licensed under AGPLv3+. */
package nodomain.freeyourgadget.gadgetbridge.nostr;

import android.content.Context;
import android.content.SharedPreferences;

import java.util.HashMap;
import java.util.Map;

import nodomain.freeyourgadget.gadgetbridge.GBApplication;
import nodomain.freeyourgadget.gadgetbridge.util.Prefs;

/**
 * Preference keys, defaults and sync state for the Nostr sync layer.
 */
public final class NostrSyncConfig {
    public static final String PREF_ENABLED = "nostr_sync_enabled";
    public static final String PREF_RELAY = "nostr_sync_relay";
    public static final String PREF_PRIVATE_KEY = "nostr_sync_private_key";
    public static final String PREF_RECIPIENT = "nostr_sync_recipient";
    public static final String PREF_KIND = "nostr_sync_kind";
    public static final String PREF_DTAG_PREFIX = "nostr_sync_dtag_prefix";
    public static final String PREF_DAYS = "nostr_sync_days";
    public static final String PREF_INTERVAL_HOURS = "nostr_sync_interval_hours";

    public static final String DEFAULT_RELAY = "wss://chat.srcz.one/";
    public static final int DEFAULT_KIND = 30079;
    public static final String DEFAULT_DTAG_PREFIX = "gb-daily-";
    public static final int DEFAULT_DAYS = 7;
    public static final int DEFAULT_INTERVAL_HOURS = 6;

    private static final String STATE_PREFS = "nostr_sync_state";
    private static final String KEY_LAST_SYNC_TIME = "last_sync_time";
    private static final String KEY_LAST_SYNC_OK = "last_sync_ok";
    private static final String KEY_LAST_SYNC_MESSAGE = "last_sync_message";
    private static final String KEY_DAY_HASH_PREFIX = "day_hash_";

    private NostrSyncConfig() {
    }

    private static Prefs prefs() {
        return GBApplication.getPrefs();
    }

    private static SharedPreferences state(Context context) {
        return context.getApplicationContext().getSharedPreferences(STATE_PREFS, Context.MODE_PRIVATE);
    }

    public static boolean isEnabled() {
        return prefs().getBoolean(PREF_ENABLED, false);
    }

    public static String getRelayUrl() {
        return prefs().getString(PREF_RELAY, DEFAULT_RELAY).trim();
    }

    public static String getPrivateKeyInput() {
        return prefs().getString(PREF_PRIVATE_KEY, "").trim();
    }

    public static String getRecipientInput() {
        return prefs().getString(PREF_RECIPIENT, "").trim();
    }

    public static int getKind() {
        return prefs().getInt(PREF_KIND, DEFAULT_KIND);
    }

    public static String getDTagPrefix() {
        final String prefix = prefs().getString(PREF_DTAG_PREFIX, DEFAULT_DTAG_PREFIX).trim();
        return prefix.isEmpty() ? DEFAULT_DTAG_PREFIX : prefix;
    }

    public static int getDays() {
        final int days = prefs().getInt(PREF_DAYS, DEFAULT_DAYS);
        return Math.max(1, Math.min(365, days));
    }

    public static int getIntervalHours() {
        final int hours = prefs().getInt(PREF_INTERVAL_HOURS, DEFAULT_INTERVAL_HOURS);
        return Math.max(1, Math.min(168, hours));
    }

    public static void setPrivateKeyInput(String value) {
        prefs().getPreferences().edit().putString(PREF_PRIVATE_KEY, value).apply();
    }

    public static void setRecipientInput(String value) {
        prefs().getPreferences().edit().putString(PREF_RECIPIENT, value).apply();
    }

    /**
     * Pubkey that the event content is encrypted to: the configured recipient,
     * or our own pubkey (self-encryption) when no recipient is configured.
     */
    public static byte[] getEncryptionPubkey(byte[] selfPrivateKey) {
        final String recipient = getRecipientInput();
        if (recipient.isEmpty()) {
            return Secp256k1.xOnlyPublicKey(selfPrivateKey);
        }
        return Nip05Resolver.resolveRecipient(recipient);
    }

    public static long getLastSyncTime(Context context) {
        return state(context).getLong(KEY_LAST_SYNC_TIME, 0L);
    }

    public static boolean getLastSyncOk(Context context) {
        return state(context).getBoolean(KEY_LAST_SYNC_OK, false);
    }

    public static String getLastSyncMessage(Context context) {
        return state(context).getString(KEY_LAST_SYNC_MESSAGE, "");
    }

    public static void setLastSync(Context context, long timeMillis, boolean ok, String message) {
        state(context).edit()
                .putLong(KEY_LAST_SYNC_TIME, timeMillis)
                .putBoolean(KEY_LAST_SYNC_OK, ok)
                .putString(KEY_LAST_SYNC_MESSAGE, message != null ? message : "")
                .apply();
    }

    public static Map<String, String> getPublishedHashes(Context context) {
        final Map<String, String> result = new HashMap<>();
        final Map<String, ?> all = state(context).getAll();
        for (final Map.Entry<String, ?> entry : all.entrySet()) {
            if (entry.getKey().startsWith(KEY_DAY_HASH_PREFIX) && entry.getValue() instanceof String) {
                result.put(entry.getKey().substring(KEY_DAY_HASH_PREFIX.length()), (String) entry.getValue());
            }
        }
        return result;
    }

    public static void setPublishedHash(Context context, String date, String hash) {
        state(context).edit().putString(KEY_DAY_HASH_PREFIX + date, hash).apply();
    }

    public static void clearPublishedHashes(Context context) {
        final SharedPreferences.Editor editor = state(context).edit();
        for (final String key : state(context).getAll().keySet()) {
            if (key.startsWith(KEY_DAY_HASH_PREFIX)) {
                editor.remove(key);
            }
        }
        editor.apply();
    }
}
