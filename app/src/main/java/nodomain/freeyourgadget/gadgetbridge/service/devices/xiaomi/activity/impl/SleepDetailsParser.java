/*  Copyright (C) 2023-2024 José Rebelo

    This file is part of Gadgetbridge.

    Gadgetbridge is free software: you can redistribute it and/or modify
    it under the terms of the GNU Affero General Public License as published
    by the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    Gadgetbridge is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU Affero General Public License for more details.

    You should have received a copy of the GNU Affero General Public License
    along with this program.  If not, see <https://www.gnu.org/licenses/>. */
package nodomain.freeyourgadget.gadgetbridge.service.devices.xiaomi.activity.impl;

import android.content.Context;
import android.widget.Toast;

import androidx.annotation.VisibleForTesting;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.BufferUnderflowException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import nodomain.freeyourgadget.gadgetbridge.GBApplication;
import nodomain.freeyourgadget.gadgetbridge.database.DBHandler;
import nodomain.freeyourgadget.gadgetbridge.database.DBHelper;
import nodomain.freeyourgadget.gadgetbridge.devices.HeartPulseSampleProvider;
import nodomain.freeyourgadget.gadgetbridge.devices.GenericHrvValueSampleProvider;
import nodomain.freeyourgadget.gadgetbridge.devices.GenericRespiratoryRateSampleProvider;
import nodomain.freeyourgadget.gadgetbridge.devices.GenericSleepScoreSampleProvider;
import nodomain.freeyourgadget.gadgetbridge.devices.XiaomiSleepStageSampleProvider;
import nodomain.freeyourgadget.gadgetbridge.devices.XiaomiSleepTimeSampleProvider;
import nodomain.freeyourgadget.gadgetbridge.devices.xiaomi.XiaomiSampleProvider;
import nodomain.freeyourgadget.gadgetbridge.entities.DaoSession;
import nodomain.freeyourgadget.gadgetbridge.entities.Device;
import nodomain.freeyourgadget\gadgetbridge.entities.GenericHrvValueSample;
import nodomain.freeyourgadget.gadgetbridge.entities.GenericSleepScoreSample;
import nodomain.freeyourgadget.gadgetbridge.entities.HeartPulseSample;
import nodomain.freeyourgadget.gadgetbridge.entities.User;
import nodomain.freeyourgadget.gadgetbridge.entities.GenericRespiratoryRateSample;
import nodomain.freeyourgadget.gadgetbridge.entities.XiaomiActivitySample;
import nodomain.freeyourgadget.gadgetbridge.entities.XiaomiActivitySampleDao;
import nodomain.freeyourgadget.gadgetbridge.entities.XiaomiSleepStageSample;
import nodomain.freeyourgadget.gadgetbridge.entities.XiaomiSleepTimeSample;
import nodomain.freeyourgadget.gadgetbridge.impl.GBDevice;
import nodomain.freeyourgadget.gadgetbridge.model.ActivitySample;
import nodomain.freeyourgadget.gadgetbridge.service.devices.xiaomi.activity.XiaomiActivityFileId;
import nodomain.freeyourgadget.gadgetbridge.service.devices.xiaomi.activity.XiaomiActivityParser;
import nodomain.freeyourgadget.gadgetbridge.util.GB;

public class SleepDetailsParser extends XiaomiActivityParser {
    private static final Logger LOG = LoggerFactory.getLogger(SleepDetailsParser.class);

    @VisibleForTesting
    Series heartRateSeries;
    @VisibleForTesting
    Series spo2Series;
    @VisibleForTesting
    Series hrvSeries;

    @VisibleForTesting
    List<XiaomiSleepTimeSample> summaries = new ArrayList<>();
    @VisibleForTesting
    List<XiaomiSleepStageSample> stages = new ArrayList<>();
    @VisibleForTesting
    List<HeartPulseSample> heartPulseSamples = new ArrayList<>();
    @VisibleForTesting
    List<GenericRespiratoryRateSample> respiratoryRateSamples = new ArrayList<>();
    @VisibleForTesting
    boolean stagesParseFailed;
    @VisibleForTesting
    int sleepEfficiency = -1;
    @VisibleForTesting
    HrvSummary hrvSummary;
    private long sleepWakeupTimeMs;

    @Override
    public boolean parse(final Context context, final GBDevice gbDevice, final XiaomiActivityFileId fileId, final byte[] bytes) {
        if (!parseData(fileId, bytes)) {
            return false;
        }
        return persist(context, gbDevice, fileId);
    }

    @VisibleForTesting
    boolean parseData(final XiaomiActivityFileId fileId, final byte[] bytes) {
        try {
            return parseDataInternal(fileId, bytes);
        } catch (final BufferUnderflowException e) {
            LOG.warn("Buffer underflow while parsing sleep details header", e);
            return false;
        }
    }

    private boolean parseDataInternal(final XiaomiActivityFileId fileId, final byte[] bytes) {
        // Seems to come both as DetailType.DETAILS (version 2) and DetailType.SUMMARY (version 4, 5)
        final int version = fileId.getVersion();
        final int headerSize;
        switch (version) {
            case 1:
            case 2:
            case 3:
            case 4:
                headerSize = 1;
                break;
            case 5:
                headerSize = 2;
                break;
            case 6: // Smart Band 11
                headerSize = 3;
                break;
            default:
                LOG.warn("Unknown sleep details version {}", fileId.getVersion());
                return false;
        }

        // Current offset in the header, which only advances if we process a field available in the version
        int headerIdx = 0;

        final ByteBuffer buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        buf.get(new byte[7]); // skip fileId bytes
        final byte fileIdPadding = buf.get();
        if (fileIdPadding != 0) {
            LOG.warn("Expected 0 padding after fileId, got {} - parsing might fail", fileIdPadding);
        }

        final byte[] header = new byte[headerSize];
        buf.get(header);

        final int isAwake = buf.get() & 0xff; // 0/1 - more correctly this would be !isSleepFinish
        headerIdx++;

        final int bedTime = buf.getInt();
        headerIdx++;

        final int wakeupTime = buf.getInt();
        headerIdx++;
        sleepWakeupTimeMs = wakeupTime * 1000L;

        int sleepQuality = -1;
        if (fileId.getVersion() >= 4) {
            if (validData(header, headerIdx)) {
                sleepQuality = buf.get() & 0xff;
            } else if (version >= 6) {
                buf.get(); // v6 always has this byte, even if flagged as invalid (e.g. naps)
            }
            headerIdx++;
        }

        // note on RR-intervals (msg type 1) on Xiaomi band 9, FW 2.3.93, HW M2345B1:
        //
        // the band collects RR interval in groups of ~10 minutes, which are then sent as msg type 1
        // along with an associated RTC timestamp. RTC timestamp jitter and drift of up to
        // +/-several seconds was observed, compared to the sum of intervals in a given msg.
        //
        // In order to preserve RR-interval continuity throughout the entire duration of sleep, as
        // is necessary for breath-detection algorithm, and to avoid negative or impossibly large
        // (false) RR intervals, we maintain an running timestamp of last heart pulse.
        // While processing msgs, in case the detected jitter is too large, the running timestamp
        // is reset to the current msg timestamp.
        long lastHeartPulseTimestamp = 0;  // tracks the true timestamp of last heart pulse across the jittery 10-minute segments

        LOG.debug("Sleep sample: bedTime: {}, wakeupTime: {}, isAwake: {}", bedTime, wakeupTime, isAwake);

        XiaomiSleepTimeSample sample = new XiaomiSleepTimeSample();
        sample.setTimestamp(bedTime * 1000L);
        sample.setWakeupTime(wakeupTime * 1000L);
        sample.setIsAwake(isAwake == 1);

        Long intoBedTime = null;
        if (fileId.getVersion() >= 5) {
            sleepEfficiency = buf.get() & 0xff; // %
            final int entrySleepDuration = buf.getInt(); // sleep latency, seconds
            final int inBedDuration = buf.getInt(); // seconds
            final int bedTime2 = buf.getInt(); // goBedTime
            final int wakeupTime2 = buf.getInt(); // leaveBedTime
            if (bedTime2 != 0) { // 0 for naps
                intoBedTime = bedTime2 * 1000L;
                sample.setIntoBedTime(intoBedTime);
            }
            headerIdx += 5;
        }

        if (version >= 6) {
            // Nightly HRV summary block (24 bytes): u16 avg, sd, median, lowerPct, upperPct,
            // middlePct, u32 timestamp, u16 max, min, baselineMax, baselineMin.
            hrvSummary = new HrvSummary(
                    buf.getShort() & 0xffff,
                    buf.getShort() & 0xffff,
                    buf.getShort() & 0xffff,
                    buf.getShort() & 0xffff,
                    buf.getShort() & 0xffff,
                    buf.getShort() & 0xffff,
                    buf.getInt() & 0xffffffffL,
                    buf.getShort() & 0xffff,
                    buf.getShort() & 0xffff,
                    buf.getShort() & 0xffff,
                    buf.getShort() & 0xffff
            );
            LOG.debug("Sleep HRV summary: avg={} sd={} median={} lowerPct={} upperPct={} middlePct={} ts={} max={} min={} baselineMax={} baselineMin={}",
                    hrvSummary.avg, hrvSummary.sd, hrvSummary.median,
                    hrvSummary.lowerPct, hrvSummary.upperPct, hrvSummary.middlePct,
                    hrvSummary.timestamp, hrvSummary.max, hrvSummary.min,
                    hrvSummary.baselineMax, hrvSummary.baselineMin);
            headerIdx += 10;
        }

        // Heart rate samples, u8 per sample. On Band 11 (v6) these are the only dense per-minute
        // HR values for the night (the daily details only cover the sparse daytime/awake minutes),
        // so they are persisted into XiaomiActivitySample alongside the existing samples.
        if (validData(header, headerIdx)) {
            LOG.debug("Heart rate samples from offset {}", Integer.toHexString(buf.position()));
            heartRateSeries = Series.read(buf, version, 1);
        }
        headerIdx++;

        // SpO2 samples, u8 per sample. Persisted into XiaomiActivitySample.SPO2, which is where
        // XiaomiSpo2SampleProvider reads from.
        if (validData(header, headerIdx)) {
            LOG.debug("SpO₂ samples from offset {}", Integer.toHexString(buf.position()));
            spo2Series = Series.read(buf, version, 1);
        }
        headerIdx++;

        if (version >= 6) {
            // HRV samples (ms), u16 per sample
            if (validData(header, headerIdx)) {
                LOG.debug("HRV samples from offset {}", Integer.toHexString(buf.position()));
                hrvSeries = Series.read(buf, version, 2);
            }
            headerIdx++;

        }

        // snore samples, float per sample
        if (fileId.getVersion() >= 3) {
            if (validData(header, headerIdx)) {
                LOG.debug("Snore level samples from offset {}", Integer.toHexString(buf.position()));
                Series.read(buf, version, 4);
            }
            headerIdx++;
        }

        LOG.debug("Sleep stage packets from offset {}", Integer.toHexString(buf.position()));

        // Do not crash if we face a buffer underflow, as the next parsing is not 100% fool-proof,
        // and we still want to persist whatever we got so far
        stagesParseFailed = false;
        try {
            while (buf.remaining() >= 17) {
                if (!readStagePacketHeader(buf)) {
                    break;
                }

                final int headerLen = buf.get() & 0xFF; // this seems to always be 17

                // This timestamp is kind of weird, is seems to sometimes be in seconds
                // and other times in nanoseconds. Message types 16 and 17 are in seconds
                final long ts = buf.getLong();
                final int parity = buf.get() & 0xFF; // sum of stage bit count should be uneven
                final int type = buf.get() & 0xFF;
                final int dataLen = ((buf.get() & 0xFF) << 8) | (buf.get() & 0xFF);

                // Known types:
                //  - acc_unk = 0,
                //  - ppg_unk = 1,
                //  - fall_asleep = 2,
                //  - wake_up = 3,
                //  - switch_ts_unk1 = 12,
                //  - switch_ts_unk2 = 13,
                //  - Summary = 16,
                //  - Stages = 17

                if (type == 0x2 || type == 0x3 || type == 0x9 || type == 0xc || type == 0xd || type == 0xe || type == 0xf || type == 0x12 || type == 0x13) {
                    // the bytes reserved for the data length are believed to be flags, as they
                    // do not actually have any data following the headers
                    continue;
                }

                final byte[] data = new byte[dataLen];
                buf.get(data);

                final ByteBuffer dataBuf = ByteBuffer.wrap(data).order(ByteOrder.BIG_ENDIAN);

                if (type == 1) {
                    // RR intervals: https://en.wikipedia.org/wiki/RR_interval
                    // add first heartbeat before intervals, if necessary
                    if (Math.abs(lastHeartPulseTimestamp - ts) > 30000) {  // 30 seconds
                        // we drifted too far from RTC timestamp, or this is the very first sample:
                        lastHeartPulseTimestamp = ts;  // resync
                        final HeartPulseSample heartPulseSample = new HeartPulseSample();
                        heartPulseSample.setTimestamp(lastHeartPulseTimestamp);
                        heartPulseSamples.add(heartPulseSample);
                    }
                    // add heartbeats after intervals
                    while (dataBuf.position() < dataBuf.limit()) {
                        final int delta = dataBuf.get() & 0xff;  // delta is in 10msec units
                        lastHeartPulseTimestamp += 10 * delta;  // convert to 1msec units for timestamps
                        final HeartPulseSample heartPulseSample = new HeartPulseSample();
                        heartPulseSample.setTimestamp(lastHeartPulseTimestamp);
                        heartPulseSamples.add(heartPulseSample);
                    }
                } else if (type == 16) {
                    final int data_0 = dataBuf.get() & 0xFF;
                    final int sleep_index = data_0 >> 4;
                    final int wake_count = data_0 & 0x0F;

                    final int sleep_duration = dataBuf.getShort() & 0xFFFF;
                    final int wake_duration  = dataBuf.getShort() & 0xFFFF;
                    final int light_duration = dataBuf.getShort() & 0xFFFF;
                    final int rem_duration   = dataBuf.getShort() & 0xFFFF;
                    final int deep_duration  = dataBuf.getShort() & 0xFFFF;

                    final int data_1 = dataBuf.get() & 0xFF;
                    // bit flags; observed values 0x05 / 0x06 in v5 bins
                    final boolean has_rem = (data_1 & 0x10) != 0;
                    final boolean has_stage = (data_1 & 0x04) != 0;

                    // Could probably be an "awake" duration after sleep
                    final int unk_duration_minutes = dataBuf.get() & 0xFF;

                    if (sample == null) {
                        sample = new XiaomiSleepTimeSample();
                        if (intoBedTime != null) {
                            sample.setIntoBedTime(intoBedTime);
                        }
                    }

                    sample.setTimestamp(bedTime * 1000L);
                    sample.setWakeupTime(wakeupTime * 1000L);
                    sample.setTotalDuration(sleep_duration);
                    sample.setDeepSleepDuration(deep_duration);
                    sample.setLightSleepDuration(light_duration);
                    sample.setRemSleepDuration(rem_duration);
                    sample.setAwakeDuration(wake_duration);

                    // FIXME: This is an array, but we end up persisting only the last sample, since
                    //        the timestamp is the primary key
                    summaries.add(sample);
                    sample = null;
                } else if (type == 17) { // Stages
                    long currentTime = ts * 1000;
                    for (int i = 0; i < dataLen / 2; i++) {
                        // when the change to the phase occurs
                        final int val = dataBuf.getShort() & 0xFFFF;

                        final int stage = val >> 12;
                        final int offsetMinutes = val & 0xFFF;

                        final XiaomiSleepStageSample stageSample = new XiaomiSleepStageSample();
                        stageSample.setTimestamp(currentTime);
                        stageSample.setStage(decodeStage(stage));
                        stages.add(stageSample);

                        currentTime += offsetMinutes * 60000L;
                    }
                } else if (type == 0xa) {
                    // Per-sample sleep readouts: 4 bytes per record.
                    //   off 0  u8  motion intensity or PPG amplitude (range 0..254, mean ~116)
                    //   off 1  u8  breathing rate in brpm (only slot used)
                    //   off 2  u8  noisy PPG-derived value; looks like a raw instantaneous
                    //              estimate used internally for the brpm calculation, not
                    //              a usable HR readout - persisting would add noise without resolution
                    //   off 3  u8  quality flag (observed: 0 dominant, 16 / 32 frequent, 1 / 17 rare)
                    // Packets emit every 10 minutes and `ts` is in nanoseconds (not seconds).
                    // The N records in a packet are distributed across the 10-min window
                    // ending at the packet's `ts`; sub-minute timestamps are not embedded,
                    // so records are spaced evenly across that window.
                    final int recordCount = dataLen / 4;
                    if (recordCount > 0) {
                        final long packetEndMs = ts / 1_000_000L;
                        final long windowMs = 10L * 60L * 1000L;
                        final long windowStartMs = packetEndMs - windowMs;
                        for (int i = 0; i < recordCount; i++) {
                            dataBuf.get(); // slot 0 (motion/amplitude) - see comment above
                            final int rate = dataBuf.get() & 0xff;
                            dataBuf.get(); // slot 2 (noisy PPG-derived value) - see comment above
                            dataBuf.get(); // slot 3 (quality flag) - see comment above

                            // Skip implausible values: brpm must be in 1..40 to count as a real reading.
                            if (rate < 1 || rate > 40) {
                                continue;
                            }

                            final long recordTs = windowStartMs
                                    + ((long) (i + 1) * windowMs) / (recordCount + 1);

                            final GenericRespiratoryRateSample rrSample = new GenericRespiratoryRateSample();
                            rrSample.setTimestamp(recordTs);
                            rrSample.setRespiratoryRate(rate);
                            respiratoryRateSamples.add(rrSample);
                        }
                    }
                } else if (type == 0x65) {
                    // Sentinel/manifest packet. Appears exactly once per file. Body is
                    // consistently the 4-byte sequence `01 03 02 2b` across all sampled v6 files.
                    LOG.debug("Sleep details sentinel packet 0x65 body {}", GB.hexdump(data));
                }
            }
        } catch (final BufferUnderflowException e) {
            LOG.warn("Buffer underflow while parsing sleep stages...", e);
            stagesParseFailed = true;
        }

        if (summaries.isEmpty()) {
            // We did not manage to find sleep stage samples - ensure we at least persist the base one
            summaries.add(sample);
        }
        return true;
    }

    private boolean persist(final Context context, final GBDevice gbDevice, final XiaomiActivityFileId fileId) {
        final int version = fileId.getVersion();
        boolean persistSuccess = !stagesParseFailed;

        // save all the samples that we got
        try (DBHandler handler = GBApplication.acquireDB()) {
            final DaoSession session = handler.getDaoSession();

            final XiaomiSleepTimeSampleProvider sampleProvider = new XiaomiSleepTimeSampleProvider(gbDevice, session);

            for (final XiaomiSleepTimeSample summary : summaries) {
                summary.setDevice(DBHelper.getDevice(gbDevice, session));
                summary.setUser(DBHelper.getUser(session));

                // Check if there is already a later sleep sample - if so, ignore this one
                // Samples for the same sleep will always have the same bedtime (timestamp), but we might get
                // multiple bedtimes until the user wakes up
                final List<XiaomiSleepTimeSample> existingSamples = sampleProvider.getAllSamples(summary.getTimestamp(), summary.getTimestamp());
                if (!existingSamples.isEmpty()) {
                    final XiaomiSleepTimeSample existingSample = existingSamples.get(0);
                    if (existingSample.getWakeupTime() > summary.getWakeupTime()) {
                        LOG.warn("Ignoring sleep sample - existing sample is more recent ({})", existingSample.getWakeupTime());
                        continue;
                    }
                }

                sampleProvider.addSample(summary);
            }
        } catch (final Exception e) {
            GB.toast(context, "Error saving sleep sample", Toast.LENGTH_LONG, GB.ERROR);
            LOG.error("Error saving sleep sample", e);
            persistSuccess = false;
        }

        // Save the sleep efficiency as the generic sleep score (0-100). It is keyed by the
        // wakeup time so it falls on the day the user woke up; insertOrReplace on
        // (timestamp, deviceId) keeps reprocessing the same session idempotent.
        if (version >= 6 && sleepEfficiency > 0 && sleepEfficiency <= 100 && sleepWakeupTimeMs > 0) {
            try (DBHandler handler = GBApplication.acquireDB()) {
                final DaoSession session = handler.getDaoSession();

                final GenericSleepScoreSample scoreSample = new GenericSleepScoreSample();
                scoreSample.setTimestamp(sleepWakeupTimeMs);
                scoreSample.setSleepScore(sleepEfficiency);

                if (!new GenericSleepScoreSampleProvider(gbDevice, session)
                        .persistSamples(Collections.singletonList(scoreSample), context)) {
                    persistSuccess = false;
                }
            } catch (final Exception e) {
                GB.toast(context, "Error saving sleep score sample", Toast.LENGTH_LONG, GB.ERROR);
                LOG.error("Error saving sleep score sample", e);
                persistSuccess = false;
            }
        }

        if (!stagesParseFailed && !stages.isEmpty()) {
            LOG.debug("Persisting {} sleep stage samples", stages.size());

            // Save the sleep stage samples
            try (DBHandler handler = GBApplication.acquireDB()) {
                final DaoSession session = handler.getDaoSession();

                final XiaomiSleepStageSampleProvider sampleProvider = new XiaomiSleepStageSampleProvider(gbDevice, session);

                sampleProvider.persistSamples(stages, context);
            } catch (final Exception e) {
                GB.toast(context, "Error saving sleep stage samples", Toast.LENGTH_LONG, GB.ERROR);
                LOG.error("Error saving sleep stage samples", e);
                persistSuccess = false;
            }
        }

        // Save the heart pulse samples
        try (DBHandler handler = GBApplication.acquireDB()) {
            final DaoSession session = handler.getDaoSession();

            final HeartPulseSampleProvider sampleProvider = new HeartPulseSampleProvider(gbDevice, session);

            sampleProvider.persistSamples(heartPulseSamples, context);
        } catch (final Exception e) {
            GB.toast(context, "Error saving heart pulse samples", Toast.LENGTH_LONG, GB.ERROR);
            LOG.error("Error saving heart pulse samples", e);
            persistSuccess = false;
        }

        if (!respiratoryRateSamples.isEmpty()) {
            try (DBHandler handler = GBApplication.acquireDB()) {
                final DaoSession session = handler.getDaoSession();
                new GenericRespiratoryRateSampleProvider(gbDevice, session)
                        .persistSamples(respiratoryRateSamples, context);
            } catch (final Exception e) {
                LOG.error("Error acquiring db for sleep respiratory rate samples", e);
                persistSuccess = false;
            }
        }

        if (hrvSeries != null) {
            final List<GenericHrvValueSample> hrvSamples = new ArrayList<>();
            for (int i = 0; i < hrvSeries.values.length; i++) {
                if (hrvSeries.values[i] > 0 && hrvSeries.values[i] != 0xffff) {
                    final GenericHrvValueSample hrvSample = new GenericHrvValueSample();
                    hrvSample.setTimestamp(hrvSeries.getTimestamp(i));
                    hrvSample.setValue(hrvSeries.values[i]);
                    hrvSamples.add(hrvSample);
                }
            }

            try (DBHandler handler = GBApplication.acquireDB()) {
                final DaoSession session = handler.getDaoSession();
                new GenericHrvValueSampleProvider(gbDevice, session).persistSamples(hrvSamples, context);
            } catch (final Exception e) {
                LOG.error("Error saving sleep hrv samples", e);
                persistSuccess = false;
            }
        }

        // Persist the dense per-minute heart rate and SpO2 series from the sleep header into
        // XiaomiActivitySample. On Band 11 (v6) the daily details do not cover the sleep minutes,
        // so without this the night only has the sparse daytime samples. The merge below keeps
        // whatever other fields an already-existing sample at the same minute holds.
        if (version >= 6 && (heartRateSeries != null || spo2Series != null)) {
            // timestamp (seconds) -> sample, so HR and SpO2 for the same minute share one row
            final Map<Integer, XiaomiActivitySample> sampleByTimestamp = new HashMap<>();

            if (heartRateSeries != null) {
                for (int i = 0; i < heartRateSeries.values.length; i++) {
                    final int hr = heartRateSeries.values[i];
                    if (hr <= 0 || hr >= 255) {
                        continue;
                    }
                    final int tsSec = (int) (heartRateSeries.getTimestamp(i) / 1000L);
                    final XiaomiActivitySample activitySample = sampleByTimestamp.computeIfAbsent(tsSec, ts -> {
                        final XiaomiActivitySample s = new XiaomiActivitySample();
                        s.setTimestamp(ts);
                        return s;
                    });
                    activitySample.setHeartRate(hr);
                }
            }

            if (spo2Series != null) {
                for (int i = 0; i < spo2Series.values.length; i++) {
                    final int spo2 = spo2Series.values[i];
                    if (spo2 < 50 || spo2 > 100) {
                        continue;
                    }
                    final int tsSec = (int) (spo2Series.getTimestamp(i) / 1000L);
                    final XiaomiActivitySample activitySample = sampleByTimestamp.computeIfAbsent(tsSec, ts -> {
                        final XiaomiActivitySample s = new XiaomiActivitySample();
                        s.setTimestamp(ts);
                        return s;
                    });
                    activitySample.setSpo2(spo2);
                }
            }

            try (DBHandler handler = GBApplication.acquireDB()) {
                final DaoSession session = handler.getDaoSession();

                final XiaomiSampleProvider sampleProvider = new XiaomiSampleProvider(gbDevice, session);
                final Device device = DBHelper.getDevice(gbDevice, session);
                final User user = DBHelper.getUser(session);

                // Merge with rows that already exist (e.g. sparse daily-details samples during
                // the night), instead of insertOrReplace which would wipe their steps / intensity
                final Map<Integer, XiaomiActivitySample> existing = new HashMap<>();
                if (!sampleByTimestamp.isEmpty()) {
                    final int minTs = Collections.min(sampleByTimestamp.keySet());
                    final int maxTs = Collections.max(sampleByTimestamp.keySet());
                    final List<XiaomiActivitySample> existingSamples = session.getXiaomiActivitySampleDao().queryBuilder()
                            .where(
                                    XiaomiActivitySampleDao.Properties.DeviceId.eq(device.getId()),
                                    XiaomiActivitySampleDao.Properties.Timestamp.ge(minTs),
                                    XiaomiActivitySampleDao.Properties.Timestamp.le(maxTs)
                            ).list();
                    for (final XiaomiActivitySample existingSample : existingSamples) {
                        existing.put(existingSample.getTimestamp(), existingSample);
                    }
                }

                final List<XiaomiActivitySample> toPersist = new ArrayList<>();
                for (final Map.Entry<Integer, XiaomiActivitySample> entry : sampleByTimestamp.entrySet()) {
                    final int tsSec = entry.getKey();
                    final XiaomiActivitySample pending = entry.getValue();

                    final XiaomiActivitySample target = existing.get(tsSec);
                    if (target != null) {
                        // only fill in the fields we have
                        boolean changed = false;
                        if (pending.getHeartRate() != 0) {
                            target.setHeartRate(pending.getHeartRate());
                            changed = true;
                        }
                        if (pending.getSpo2() != null && pending.getSpo2() != 0) {
                            target.setSpo2(pending.getSpo2());
                            changed = true;
                        }
                        if (changed) {
                            toPersist.add(target);
                        }
                    } else {
                        pending.setDevice(device);
                        pending.setUser(user);
                        pending.setProvider(sampleProvider);
                        pending.setActiveCalories(ActivitySample.NOT_MEASURED);
                        pending.setDistanceCm(ActivitySample.NOT_MEASURED);
                        pending.setEnergy(ActivitySample.NOT_MEASURED);
                        toPersist.add(pending);
                    }
                }

                if (!toPersist.isEmpty()) {
                    sampleProvider.addGBActivitySamples(toPersist);
                }
            } catch (final Exception e) {
                GB.toast(context, "Error saving sleep activity samples", Toast.LENGTH_LONG, GB.ERROR);
                LOG.error("Error saving sleep activity samples", e);
                persistSuccess = false;
            }
        }

        return persistSuccess;
    }

    /**
     * The 24-byte v6 nightly HRV summary block from the sleep header. The per-minute HRV values
     * are parsed from the HRV series; this is the band's own summary of the night.
     */
    @VisibleForTesting
    static class HrvSummary {
        final int avg;
        final int sd;
        final int median;
        final int lowerPct;
        final int upperPct;
        final int middlePct;
        final long timestamp;
        final int max;
        final int min;
        final int baselineMax;
        final int baselineMin;

        HrvSummary(final int avg,
                   final int sd,
                   final int median,
                   final int lowerPct,
                   final int upperPct,
                   final int middlePct,
                   final long timestamp,
                   final int max,
                   final int min,
                   final int baselineMax,
                   final int baselineMin) {
            this.avg = avg;
            this.sd = sd;
            this.median = median;
            this.lowerPct = lowerPct;
            this.upperPct = upperPct;
            this.middlePct = middlePct;
            this.timestamp = timestamp;
            this.max = max;
            this.min = min;
            this.baselineMax = baselineMax;
            this.baselineMin = baselineMin;
        }
    }

    /**
     * A series of samples in the sleep details header: u16 unit (seconds per sample), u16 count,
     * u32 firstRecordTime (version 2+, otherwise bedTime), followed by count samples.
     */
    @VisibleForTesting
    static class Series {
        final int unit;
        final long firstRecordTime;
        final int[] values;

        private Series(final int unit, final long firstRecordTime, final int[] values) {
            this.unit = unit;
            this.firstRecordTime = firstRecordTime;
            this.values = values;
        }

        static Series read(final ByteBuffer buf, final int version, final int bytesPerSample) {
            final int unit = buf.getShort() & 0xffff;
            final int count = buf.getShort() & 0xffff;
            long firstRecordTime = 0;
            final int[] values = new int[count];

            if (count > 0) {
                if (version >= 2) {
                    firstRecordTime = buf.getInt() & 0xffffffffL;
                }

                for (int i = 0; i < count; i++) {
                    switch (bytesPerSample) {
                        case 1:
                            values[i] = buf.get() & 0xff;
                            break;
                        case 2:
                            values[i] = buf.getShort() & 0xffff;
                            break;
                        default:
                            buf.position(buf.position() + bytesPerSample); // skip (e.g. float)
                    }
                }
            }

            return new Series(unit, firstRecordTime, values);
        }

        /** Timestamp of sample i in milliseconds */
        long getTimestamp(final int i) {
            return (firstRecordTime + (long) unit * i) * 1000L;
        }
    }

    private static boolean readStagePacketHeader(final ByteBuffer buffer) {
        while (buffer.remaining() >= 17) {
            if (buffer.getInt() == 0xfffcfafb) {
                return true;
            }
            // rollback to second byte of header
            buffer.position(buffer.position() - 3);
        }
        return false;
    }

    private static int decodeStage(int rawStage) {
        switch (rawStage) {
            case 0:
                return 5; // AWAKE
            case 1:
                return 3; // LIGHT_SLEEP
            case 2:
                return 2; // DEEP_SLEEP
            case 3:
                return 4; // REM_SLEEP
            case 4:
                return 0; // NOT_SLEEP
            default:
                return 1; // N/A
        }
    }
}
