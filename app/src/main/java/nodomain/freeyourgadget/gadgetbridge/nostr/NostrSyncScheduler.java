/*  Part of Gadgetbridge. Licensed under AGPLv3+. */
package nodomain.freeyourgadget.gadgetbridge.nostr;

import android.app.AlarmManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.os.SystemClock;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Schedules periodic Nostr syncs as a fallback for when the device is in power
 * save mode (or for catching up after being offline).
 */
public final class NostrSyncScheduler {
    private static final Logger LOG = LoggerFactory.getLogger(NostrSyncScheduler.class);
    public static final String ACTION_SYNC_ALARM =
            "nodomain.freeyourgadget.gadgetbridge.action.NOSTR_SYNC_ALARM";
    private static final int REQUEST_CODE = 4712;

    private NostrSyncScheduler() {
    }

    public static void enable(final Context context) {
        scheduleAlarm(context, NostrSyncConfig.getIntervalHours(), NostrSyncConfig.isEnabled());
    }

    public static void scheduleAlarm(final Context context, final int intervalHours, final boolean enabled) {
        final Intent intent = new Intent(context, NostrSyncReceiver.class);
        intent.setAction(ACTION_SYNC_ALARM);
        final PendingIntent pendingIntent = PendingIntent.getBroadcast(
                context, REQUEST_CODE, intent,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE
        );
        final AlarmManager alarmManager = (AlarmManager) context.getSystemService(Context.ALARM_SERVICE);
        if (alarmManager == null) {
            return;
        }
        alarmManager.cancel(pendingIntent);
        if (!enabled) {
            LOG.info("Nostr periodic sync disabled");
            return;
        }
        final long periodMillis = Math.max(1, intervalHours) * 60L * 60L * 1000L;
        LOG.info("Scheduling periodic Nostr sync every {} hour(s)", intervalHours);
        alarmManager.setInexactRepeating(
                AlarmManager.ELAPSED_REALTIME,
                SystemClock.elapsedRealtime() + periodMillis,
                periodMillis,
                pendingIntent
        );
    }
}
