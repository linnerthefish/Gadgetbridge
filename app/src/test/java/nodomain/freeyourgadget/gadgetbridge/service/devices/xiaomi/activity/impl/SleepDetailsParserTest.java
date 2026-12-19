package nodomain.freeyourgadget.gadgetbridge.service.devices.xiaomi.activity.impl;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import org.junit.Test;

import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;

import nodomain.freeyourgadget.gadgetbridge.database.DBHelper;
import nodomain.freeyourgadget.gadgetbridge.devices.GenericSleepScoreSampleProvider;
import nodomain.freeyourgadget.gadgetbridge.entities.GenericSleepScoreSample;
import nodomain.freeyourgadget.gadgetbridge.impl.GBDevice;
import nodomain.freeyourgadget.gadgetbridge.service.devices.xiaomi.activity.XiaomiActivityFileId;
import nodomain.freeyourgadget.gadgetbridge.service.devices.xiaomi.activity.XiaomiActivityParser;
import nodomain.freeyourgadget.gadgetbridge.test.TestBase;

/**
 * Tests for the v6 sleep details parser using SYNTHETIC files from
 * test/resources/xiaomi/sleep/ (no real health data). They follow the layout
 * observed on the Smart Band 11 and contain invented values.
 */
public class SleepDetailsParserTest extends TestBase {
    private byte[] readFixture(final String name) throws Exception {
        try (InputStream in = getClass().getClassLoader().getResourceAsStream("xiaomi/sleep/" + name)) {
            assertNotNull(name, in);
            return in.readAllBytes();
        }
    }

    private SleepDetailsParser parse(final String name) throws Exception {
        final byte[] bytes = readFixture(name);
        final XiaomiActivityFileId fileId = XiaomiActivityFileId.from(bytes);
        assertEquals(6, fileId.getVersion());
        final XiaomiActivityParser parser = XiaomiActivityParser.create(fileId, getContext());
        assertTrue(parser instanceof SleepDetailsParser);
        final SleepDetailsParser sleepParser = (SleepDetailsParser) parser;
        assertTrue(sleepParser.parseData(fileId, bytes));
        return sleepParser;
    }

    private static double meanNonZero(final int[] values) {
        int sum = 0, n = 0;
        for (final int v : values) {
            if (v > 0) {
                sum += v;
                n++;
            }
        }
        return n == 0 ? 0 : (double) sum / n;
    }

    private static int countValid(final int[] values) {
        int n = 0;
        for (final int v : values) {
            if (v > 0 && v != 0xffff) {
                n++;
            }
        }
        return n;
    }

    private static long[] validTimestamps(final SleepDetailsParser.Series series) {
        final List<Long> ts = new ArrayList<>();
        for (int i = 0; i < series.values.length; i++) {
            if (series.values[i] > 0 && series.values[i] != 0xffff) {
                ts.add(series.getTimestamp(i));
            }
        }
        final long[] out = new long[ts.size()];
        for (int i = 0; i < ts.size(); i++) {
            out[i] = ts.get(i);
        }
        return out;
    }

    @Test
    public void parsesV6WithoutSpo2() throws Exception {
        final SleepDetailsParser parser = parse("sleep-v6-no-spo2.bin");

        assertNotNull(parser.heartRateSeries);
        assertEquals(60, parser.heartRateSeries.unit);
        assertEquals(1700000000L, parser.heartRateSeries.firstRecordTime);
        assertEquals(10, parser.heartRateSeries.values.length);
        // values [62,61,63,0,64,0,0,60,65,62] -> non-zero mean 62.43
        assertEquals(62.43, meanNonZero(parser.heartRateSeries.values), 0.01);

        assertNull(parser.spo2Series);

        assertNotNull(parser.hrvSeries);
        assertEquals(600, parser.hrvSeries.unit);
        assertEquals(5, parser.hrvSeries.values.length);
        // values [33,0,34,0,35] -> non-zero mean 34.0
        assertEquals(34.0, meanNonZero(parser.hrvSeries.values), 0.01);

        final long[] hrvTs = validTimestamps(parser.hrvSeries);
        assertEquals(3, hrvTs.length);
        assertEquals(1700000000000L, hrvTs[0]);

        // stage packets after the header must still be parsed
        assertEquals(1, parser.summaries.size());
        assertEquals(480, (int) parser.summaries.get(0).getTotalDuration());
        assertFalse(parser.stages.isEmpty());
        assertFalse(parser.heartPulseSamples.isEmpty());

        assertEquals(88, parser.sleepEfficiency);
        assertNotNull(parser.hrvSummary);
        assertEquals(34, parser.hrvSummary.avg);
        assertEquals(5, parser.hrvSummary.sd);
        assertEquals(34, parser.hrvSummary.median);
        assertEquals(25, parser.hrvSummary.lowerPct);
        assertEquals(75, parser.hrvSummary.upperPct);
        assertEquals(50, parser.hrvSummary.middlePct);
        assertEquals(1700000000L, parser.hrvSummary.timestamp);
        assertEquals(50, parser.hrvSummary.max);
        assertEquals(20, parser.hrvSummary.min);
        assertEquals(60, parser.hrvSummary.baselineMax);
        assertEquals(15, parser.hrvSummary.baselineMin);
    }

    @Test
    public void parsesV6WithSpo2() throws Exception {
        final SleepDetailsParser parser = parse("sleep-v6-with-spo2.bin");

        assertEquals(8, parser.heartRateSeries.values.length);
        assertNotNull(parser.spo2Series);
        assertEquals(60, parser.spo2Series.unit);
        assertEquals(8, parser.spo2Series.values.length);
        // values [96,97,0,95,98,0,96,97] -> non-zero mean 96.5
        final double spo2 = meanNonZero(parser.spo2Series.values);
        assertTrue("spo2 " + spo2, spo2 > 92 && spo2 < 100);
        assertEquals(4, parser.hrvSeries.values.length);
        assertEquals(3, countValid(parser.hrvSeries.values));
        assertEquals(1, parser.summaries.size());
        assertFalse(parser.stages.isEmpty());
        assertEquals(88, parser.sleepEfficiency);
        assertNotNull(parser.hrvSummary);
    }

    @Test
    public void parsesV6Nap() throws Exception {
        // nap: sleepQuality bit not set, but the byte is still present
        final SleepDetailsParser parser = parse("sleep-v6-nap.bin");

        assertEquals(4, parser.heartRateSeries.values.length);
        assertEquals(4, parser.spo2Series.values.length);
        assertEquals(2, parser.hrvSeries.values.length);
        assertEquals(1, countValid(parser.hrvSeries.values));
        // quality bit is clear, but the metadata (including efficiency) is still present
        assertEquals(80, parser.sleepEfficiency);
        assertNotNull(parser.hrvSummary);
    }

    @Test
    public void persistsV6SleepEfficiencyAsSleepScoreIdempotently() throws Exception {
        final GBDevice device = createDummyGDevice("00:00:00:00:11:11");
        DBHelper.getDevice(device, daoSession);

        final byte[] bytes = readFixture("sleep-v6-no-spo2.bin");
        final XiaomiActivityFileId fileId = XiaomiActivityFileId.from(bytes);
        final long wakeupTimestamp = 1700025200L * 1000L;
        final GenericSleepScoreSampleProvider provider = new GenericSleepScoreSampleProvider(device, daoSession);

        final SleepDetailsParser firstParser = (SleepDetailsParser) XiaomiActivityParser.create(fileId, getContext());
        assertTrue(firstParser.parse(getContext(), device, fileId, bytes));
        List<GenericSleepScoreSample> scores = provider.getAllSamples(wakeupTimestamp, wakeupTimestamp);
        assertEquals(1, scores.size());
        assertEquals(88, scores.get(0).getSleepScore());

        // Reprocessing the same session must overwrite the same (timestamp, device) row.
        final SleepDetailsParser secondParser = (SleepDetailsParser) XiaomiActivityParser.create(fileId, getContext());
        assertTrue(secondParser.parse(getContext(), device, fileId, bytes));
        scores = provider.getAllSamples(wakeupTimestamp, wakeupTimestamp);
        assertEquals(1, scores.size());
        assertEquals(88, scores.get(0).getSleepScore());
    }
}
