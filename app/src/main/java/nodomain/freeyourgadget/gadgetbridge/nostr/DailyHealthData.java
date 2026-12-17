/*  Part of Gadgetbridge. Licensed under AGPLv3+. */
package nodomain.freeyourgadget.gadgetbridge.nostr;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * One day of aggregated health data, serialized deterministically so that the
 * content hash can be compared to decide whether an event needs to be re-published.
 */
public final class DailyHealthData {
    public static final int SCHEMA = 1;

    public final String date;
    public final String timezoneId;
    public final int timezoneOffsetMinutes;

    public long steps;
    public long distanceCm;
    public long activeCalories;
    public long restingCalories;

    public long sleepLightSeconds;
    public long sleepDeepSeconds;
    public long sleepRemSeconds;
    public long sleepAwakeSeconds;

    public final List<long[]> heartRate = new ArrayList<>(); // [timestamp_seconds, bpm]
    public final List<SleepSession> sleepSessions = new ArrayList<>();

    public static final class SleepSession {
        public final long start;
        public final long end;
        public final long lightSeconds;
        public final long deepSeconds;
        public final long remSeconds;
        public final long awakeSeconds;

        public SleepSession(long start, long end, long lightSeconds, long deepSeconds,
                            long remSeconds, long awakeSeconds) {
            this.start = start;
            this.end = end;
            this.lightSeconds = lightSeconds;
            this.deepSeconds = deepSeconds;
            this.remSeconds = remSeconds;
            this.awakeSeconds = awakeSeconds;
        }
    }

    public DailyHealthData(String date, String timezoneId, int timezoneOffsetMinutes) {
        this.date = date;
        this.timezoneId = timezoneId;
        this.timezoneOffsetMinutes = timezoneOffsetMinutes;
    }

    public long getSleepTotalSeconds() {
        return sleepLightSeconds + sleepDeepSeconds + sleepRemSeconds;
    }

    public boolean isEmpty() {
        return steps <= 0
                && distanceCm <= 0
                && activeCalories <= 0
                && restingCalories <= 0
                && getSleepTotalSeconds() <= 0
                && sleepSessions.isEmpty()
                && heartRate.isEmpty();
    }

    public String toJson() {
        final StringBuilder sb = new StringBuilder(1024);
        sb.append('{');
        sb.append("\"schema\":").append(SCHEMA);
        sb.append(",\"source\":\"gadgetbridge\"");
        sb.append(",\"date\":").append(JsonUtil.quote(date));
        sb.append(",\"timezone\":").append(JsonUtil.quote(timezoneId));
        sb.append(",\"timezone_offset_minutes\":").append(timezoneOffsetMinutes);
        sb.append(",\"steps\":").append(steps);
        sb.append(",\"distance_m\":").append(Math.round(distanceCm / 100.0));
        sb.append(",\"active_calories\":").append(activeCalories);
        sb.append(",\"resting_calories\":").append(restingCalories);
        sb.append(",\"sleep_minutes\":{");
        sb.append("\"total\":").append(getSleepTotalSeconds() / 60);
        sb.append(",\"light\":").append(sleepLightSeconds / 60);
        sb.append(",\"deep\":").append(sleepDeepSeconds / 60);
        sb.append(",\"rem\":").append(sleepRemSeconds / 60);
        sb.append(",\"awake\":").append(sleepAwakeSeconds / 60);
        sb.append('}');
        sb.append(",\"sleep_sessions\":[");
        for (int i = 0; i < sleepSessions.size(); i++) {
            if (i > 0) {
                sb.append(',');
            }
            final SleepSession s = sleepSessions.get(i);
            sb.append("{\"start\":").append(s.start)
                    .append(",\"end\":").append(s.end)
                    .append(",\"light_minutes\":").append(s.lightSeconds / 60)
                    .append(",\"deep_minutes\":").append(s.deepSeconds / 60)
                    .append(",\"rem_minutes\":").append(s.remSeconds / 60)
                    .append(",\"awake_minutes\":").append(s.awakeSeconds / 60)
                    .append('}');
        }
        sb.append(']');
        sb.append(",\"heart_rate\":[");
        for (int i = 0; i < heartRate.size(); i++) {
            if (i > 0) {
                sb.append(',');
            }
            final long[] point = heartRate.get(i);
            sb.append('[').append(point[0]).append(',').append(point[1]).append(']');
        }
        sb.append("]}");
        return sb.toString();
    }

    public String dTag(String prefix) {
        return prefix + date;
    }

    public static String formatDate(java.util.Calendar day, java.util.TimeZone tz) {
        final java.text.SimpleDateFormat fmt = new java.text.SimpleDateFormat("yyyy-MM-dd", Locale.US);
        fmt.setTimeZone(tz);
        return fmt.format(day.getTime());
    }
}
