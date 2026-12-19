/*  Copyright (C) 2026 Francesco Colasuonno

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
    along with this program.  If not, see <http://www.gnu.org/licenses/>. */
package nodomain.freeyourgadget.gadgetbridge.devices.xiaomi.watches;

import androidx.annotation.NonNull;

import java.util.regex.Pattern;

import nodomain.freeyourgadget.gadgetbridge.R;
import nodomain.freeyourgadget.gadgetbridge.devices.ComputedHrvSummarySampleProvider;
import nodomain.freeyourgadget.gadgetbridge.devices.GenericHrvValueSampleProvider;
import nodomain.freeyourgadget.gadgetbridge.devices.GenericSleepScoreSampleProvider;
import nodomain.freeyourgadget.gadgetbridge.devices.TimeSampleProvider;
import nodomain.freeyourgadget.gadgetbridge.entities.DaoSession;
import nodomain.freeyourgadget.gadgetbridge.impl.GBDevice;
import nodomain.freeyourgadget.gadgetbridge.model.HrvSummarySample;
import nodomain.freeyourgadget.gadgetbridge.model.HrvValueSample;
import nodomain.freeyourgadget.gadgetbridge.model.SleepScoreSample;

/**
 * Xiaomi Smart Band 11.
 *
 * <p>Built on top of {@link MiBand10Coordinator}, which is the closest known relative.
 * The band advertises itself as {@code Xiaomi Smart Band 11 XXXX} — exactly the same
 * naming scheme as the band 10 — and belongs to the same Xiaomi protobuf device family,
 * so only the advertised-name pattern has to differ.
 *
 * <p>Observed advertisement: {@code Xiaomi Smart Band 11 3C8D}.
 */
public class MiBand11Coordinator extends MiBand10Coordinator {
    @Override
    public int getDeviceNameResource() {
        return R.string.devicetype_miband11;
    }

    @Override
    protected Pattern getSupportedDeviceName() {
        return Pattern.compile("^Xiaomi Smart Band 11 [0-9A-F]{4}$");
    }

    @Override
    public boolean supportsHrvMeasurement(@NonNull final GBDevice device) {
        // Persisted from the sleep details (v6) - see SleepDetailsParser
        return true;
    }

    @Override
    public TimeSampleProvider<? extends HrvValueSample> getHrvValueSampleProvider(final GBDevice device, final DaoSession session) {
        return new GenericHrvValueSampleProvider(device, session);
    }

    @Override
    public TimeSampleProvider<? extends HrvSummarySample> getHrvSummarySampleProvider(final GBDevice device, final DaoSession session) {
        return new ComputedHrvSummarySampleProvider(getHrvValueSampleProvider(device, session), device, session);
    }

    @Override
    public boolean supportsSleepScore(@NonNull final GBDevice device) {
        // Sleep efficiency from the sleep details (v6) - see SleepDetailsParser
        return true;
    }

    @Override
    public TimeSampleProvider<? extends SleepScoreSample> getSleepScoreProvider(final GBDevice device, final DaoSession session) {
        return new GenericSleepScoreSampleProvider(device, session);
    }

    @Override
    public boolean isExperimental() {
        return true;
    }
}
