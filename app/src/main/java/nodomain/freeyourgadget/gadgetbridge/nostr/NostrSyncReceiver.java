/*  Part of Gadgetbridge. Licensed under AGPLv3+. */
package nodomain.freeyourgadget.gadgetbridge.nostr;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Receives the periodic alarm. On power connected the app triggers a sync as well.
 */
public class NostrSyncReceiver extends BroadcastReceiver {
    private static final Logger LOG = LoggerFactory.getLogger(NostrSyncReceiver.class);

    @Override
    public void onReceive(final Context context, final Intent intent) {
        final String action = intent != null ? intent.getAction() : null;
        if (!NostrSyncConfig.isEnabled()) {
            return;
        }
        if (NostrSyncScheduler.ACTION_SYNC_ALARM.equals(action)) {
            LOG.info("Periodic Nostr sync triggered");
            final PendingResult pendingResult = goAsync();
            NostrSyncManager.syncAsync(context, false, result -> pendingResult.finish());
        } else if (Intent.ACTION_POWER_CONNECTED.equals(action)) {
            LOG.info("Power connected, triggering Nostr sync");
            final PendingResult pendingResult = goAsync();
            NostrSyncManager.syncAsync(context, false, result -> pendingResult.finish());
        }
    }
}
