/*  Part of Gadgetbridge. Licensed under AGPLv3+. */
package nodomain.freeyourgadget.gadgetbridge.nostr;

import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.os.BatteryManager;
import android.os.Handler;
import android.os.Looper;
import android.os.PowerManager;

import androidx.core.content.ContextCompat;
import androidx.localbroadcastmanager.content.LocalBroadcastManager;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import nodomain.freeyourgadget.gadgetbridge.GBApplication;

/**
 * Real-time push triggers: when new Gadgetbridge data arrives and the phone "has
 * power" (is charging, or is not in power save mode), publish shortly after.
 * When the phone is in power save mode and not charging, only the periodic alarm
 * and manual sync run.
 */
public final class NostrSyncTriggers {
    private static final Logger LOG = LoggerFactory.getLogger(NostrSyncTriggers.class);
    private static final long DEBOUNCE_MS = 4000L;

    private static boolean registered = false;
    private static Handler handler;
    private static Runnable pendingSync;
    private static BroadcastReceiver newDataReceiver;
    private static BroadcastReceiver powerReceiver;

    private NostrSyncTriggers() {
    }

    public static synchronized void register(final Context context) {
        if (registered) {
            return;
        }
        registered = true;
        handler = new Handler(Looper.getMainLooper());

        newDataReceiver = new BroadcastReceiver() {
            @Override
            public void onReceive(final Context ctx, final Intent intent) {
                if (GBApplication.ACTION_NEW_DATA.equals(intent.getAction())) {
                    LOG.debug("New Gadgetbridge data available");
                    maybeTrigger(ctx.getApplicationContext());
                }
            }
        };
        LocalBroadcastManager.getInstance(context).registerReceiver(newDataReceiver, new IntentFilter(GBApplication.ACTION_NEW_DATA));

        powerReceiver = new BroadcastReceiver() {
            @Override
            public void onReceive(final Context ctx, final Intent intent) {
                if (Intent.ACTION_POWER_CONNECTED.equals(intent.getAction())) {
                    maybeTrigger(ctx.getApplicationContext());
                }
            }
        };
        ContextCompat.registerReceiver(
                context,
                powerReceiver,
                new IntentFilter(Intent.ACTION_POWER_CONNECTED),
                ContextCompat.RECEIVER_NOT_EXPORTED
        );
    }

    public static boolean hasPower(final Context context) {
        final boolean charging = isCharging(context);
        final PowerManager powerManager = (PowerManager) context.getSystemService(Context.POWER_SERVICE);
        final boolean powerSave = powerManager != null && powerManager.isPowerSaveMode();
        return charging || !powerSave;
    }

    private static boolean isCharging(final Context context) {
        final Intent battery = context.registerReceiver(null, new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
        if (battery == null) {
            return false;
        }
        final int status = battery.getIntExtra(BatteryManager.EXTRA_STATUS, -1);
        return status == BatteryManager.BATTERY_STATUS_CHARGING || status == BatteryManager.BATTERY_STATUS_FULL;
    }

    private static void maybeTrigger(final Context context) {
        if (!NostrSyncConfig.isEnabled()) {
            return;
        }
        if (!hasPower(context)) {
            LOG.debug("Not pushing in real time: power save mode and not charging");
            return;
        }
        if (handler == null) {
            handler = new Handler(Looper.getMainLooper());
        }
        if (pendingSync != null) {
            handler.removeCallbacks(pendingSync);
        }
        pendingSync = () -> {
            pendingSync = null;
            NostrSyncManager.syncAsync(context, false);
        };
        handler.postDelayed(pendingSync, DEBOUNCE_MS);
    }
}
