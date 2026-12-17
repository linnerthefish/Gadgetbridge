/*  Part of Gadgetbridge. Licensed under AGPLv3+. */
package nodomain.freeyourgadget.gadgetbridge.nostr;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.ArrayList;
import java.util.Calendar;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TimeZone;
import java.util.TreeMap;

import nodomain.freeyourgadget.gadgetbridge.database.DBHandler;
import nodomain.freeyourgadget.gadgetbridge.database.DBHelper;
import nodomain.freeyourgadget.gadgetbridge.devices.SampleProvider;
import nodomain.freeyourgadget.gadgetbridge.devices.SleepSessionProvider;
import nodomain.freeyourgadget.gadgetbridge.entities.Device;
import nodomain.freeyourgadget.gadgetbridge.entities.DaoSession;
import nodomain.freeyourgadget.gadgetbridge.impl.GBDevice;
import nodomain.freeyourgadget.gadgetbridge.model.ActivityKind;
import nodomain.freeyourgadget.gadgetbridge.model.ActivitySample;
import nodomain.freeyourgadget.gadgetbridge.model.DailyTotals;
import nodomain.freeyourgadget.gadgetbridge.model.SleepSession;
import nodomain.freeyourgadget.gadgetbridge.util.DeviceHelper;

/**
 * Reads the existing Gadgetbridge database (SQLite stays the source of truth) and
 * aggregates per-day health data into {@link DailyHealthData}.
 */
public final class HealthDataCollector {
    private static final Logger LOG = LoggerFactory.getLogger(HealthDataCollector.class);

    private HealthDataCollector() {
    }

    /**
     * Collects the last {@code days} days ending with today (local timezone).
     */
    public static List<DailyHealthData> collectDays(final DBHandler db, final int days,
                                                    final TimeZone tz, final long nowMillis) {
        final List<DailyHealthData> result = new ArrayList<>();
        final List<GBDevice> devices = getSupportedDevices(db.getDaoSession());
        if (devices.isEmpty()) {
            LOG.info("No supported devices in database, nothing to collect");
            return result;
        }

        final Calendar day = Calendar.getInstance(tz, Locale.US);
        day.setTimeInMillis(nowMillis);
        day.set(Calendar.HOUR_OF_DAY, 0);
        day.set(Calendar.MINUTE, 0);
        day.set(Calendar.SECOND, 0);
        day.set(Calendar.MILLISECOND, 0);
        day.add(Calendar.DAY_OF_YEAR, -(Math.max(1, days) - 1));

        for (int i = 0; i < Math.max(1, days); i++) {
            try {
                result.add(collectOneDay(db, devices, day, tz));
            } catch (Exception e) {
                LOG.error("Failed to collect health data for " + DailyHealthData.formatDate(day, tz), e);
            }
            day.add(Calendar.DAY_OF_YEAR, 1);
        }
        return result;
    }

    private static List<GBDevice> getSupportedDevices(final DaoSession session) {
        final List<GBDevice> result = new ArrayList<>();
        final List<Device> dbDevices = DBHelper.getActiveDevices(session);
        for (final Device dbDevice : dbDevices) {
            try {
                final GBDevice gbDevice = DeviceHelper.getInstance().toGBDevice(dbDevice);
                if (gbDevice != null && gbDevice.getType().isSupported()) {
                    result.add(gbDevice);
                }
            } catch (Exception e) {
                LOG.warn("Skipping unsupported device " + dbDevice.getName(), e);
            }
        }
        return result;
    }

    private static DailyHealthData collectOneDay(final DBHandler db, final List<GBDevice> devices,
                                                 final Calendar day, final TimeZone tz) {
        final String date = DailyHealthData.formatDate(day, tz);
        final Calendar dayStart = (Calendar) day.clone();
        final long dayStartSec = dayStart.getTimeInMillis() / 1000L;
        final Calendar nextDay = (Calendar) dayStart.clone();
        nextDay.add(Calendar.DAY_OF_YEAR, 1);
        final long dayEndSec = nextDay.getTimeInMillis() / 1000L - 1;
        final int offsetMinutes = tz.getOffset(dayStart.getTimeInMillis()) / 60000;
        final DailyHealthData data = new DailyHealthData(date, tz.getID(), offsetMinutes);

        final Map<Long, Integer> heartRateByTs = new TreeMap<>();
        final int sleepWindowStart = (int) (dayStartSec - 12 * 3600L);
        final int sleepWindowEndExclusive = sleepWindowStart + 86400;

        for (final GBDevice device : devices) {
            try {
                final SampleProvider<? extends ActivitySample> provider =
                        device.getDeviceCoordinator().getSampleProvider(device, db.getDaoSession());
                if (provider == null) {
                    continue;
                }

                // Totals (steps, distance, calories) use the same code path as widgets/charts
                final DailyTotals totals = DailyTotals.getDailyTotalsForDevice(device, (Calendar) day.clone(), db);
                data.steps += totals.getSteps();
                data.distanceCm += totals.getDistance();
                data.activeCalories += totals.getActiveCalories();
                data.restingCalories += totals.getRestingCalories();

                // Heart rate series from the activity samples
                final List<? extends ActivitySample> daySamples =
                        provider.getAllActivitySamples((int) dayStartSec, (int) dayEndSec);
                if (daySamples != null) {
                    for (final ActivitySample sample : daySamples) {
                        final int hr = sample.getHeartRate();
                        if (hr > 0 && hr != ActivitySample.NOT_MEASURED) {
                            heartRateByTs.put((long) sample.getTimestamp(), hr);
                        }
                    }
                }

                // Sleep sessions attributed to this day (midnight-12h .. midnight+12h)
                final SleepSessionProvider sleepProvider =
                        device.getDeviceCoordinator().getSleepSessionProvider(device, db.getDaoSession());
                if (sleepProvider != null) {
                    final List<SleepSession> sessions =
                            sleepProvider.getSleepSessionsCenteredIn(sleepWindowStart, sleepWindowEndExclusive);
                    for (final SleepSession session : sessions) {
                        // Generic sleep-any stages have no specific stage, count them as light
                        final long light = session.getLightSleepDuration()
                                + session.getDuration(ActivityKind.SLEEP_ANY);
                        final long deep = session.getDeepSleepDuration();
                        final long rem = session.getRemSleepDuration();
                        final long awake = session.getAwakeSleepDuration();
                        if (light + deep + rem + awake <= 0) {
                            continue;
                        }
                        data.sleepLightSeconds += light;
                        data.sleepDeepSeconds += deep;
                        data.sleepRemSeconds += rem;
                        data.sleepAwakeSeconds += awake;
                        data.sleepSessions.add(new DailyHealthData.SleepSession(
                                session.getStartTime() / 1000L,
                                session.getEndTime() / 1000L,
                                light, deep, rem, awake));
                    }
                }
            } catch (Exception e) {
                LOG.warn("Failed to collect data for device " + device.getName() + " on " + date, e);
            }
        }

        for (final Map.Entry<Long, Integer> entry : heartRateByTs.entrySet()) {
            data.heartRate.add(new long[]{entry.getKey(), entry.getValue()});
        }
        return data;
    }
}
