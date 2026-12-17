/*  Part of Gadgetbridge. Licensed under AGPLv3+. */
package nodomain.freeyourgadget.gadgetbridge.nostr;

import org.json.JSONArray;
import org.json.JSONObject;
import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class DailyHealthDataTest {

    @Test
    public void testDeterministicJson() throws Exception {
        final DailyHealthData data = new DailyHealthData("2026-12-16", "Asia/Shanghai", 480);
        data.steps = 12345;
        data.distanceCm = 912345;
        data.activeCalories = 321;
        data.restingCalories = 1450;
        data.sleepLightSeconds = 9000;
        data.sleepDeepSeconds = 4800;
        data.sleepRemSeconds = 3600;
        data.sleepAwakeSeconds = 300;
        data.sleepSessions.add(new DailyHealthData.SleepSession(1000, 2000, 9000, 4800, 3600, 300));
        data.heartRate.add(new long[]{1765800000L, 62});
        data.heartRate.add(new long[]{1765800060L, 65});

        final String json = data.toJson();
        assertEquals(json, data.toJson());
        assertFalse(data.isEmpty());

        final JSONObject obj = new JSONObject(json);
        assertEquals(1, obj.getInt("schema"));
        assertEquals("gadgetbridge", obj.getString("source"));
        assertEquals("2026-12-16", obj.getString("date"));
        assertEquals("Asia/Shanghai", obj.getString("timezone"));
        assertEquals(480, obj.getInt("timezone_offset_minutes"));
        assertEquals(12345, obj.getLong("steps"));
        assertEquals(9123, obj.getLong("distance_m"));
        assertEquals(321, obj.getLong("active_calories"));
        assertEquals(1450, obj.getLong("resting_calories"));
        final JSONObject sleep = obj.getJSONObject("sleep_minutes");
        assertEquals(290, sleep.getInt("total"));
        assertEquals(150, sleep.getInt("light"));
        assertEquals(80, sleep.getInt("deep"));
        assertEquals(60, sleep.getInt("rem"));
        assertEquals(5, sleep.getInt("awake"));
        final JSONArray sessions = obj.getJSONArray("sleep_sessions");
        assertEquals(1, sessions.length());
        assertEquals(1000, sessions.getJSONObject(0).getLong("start"));
        final JSONArray hr = obj.getJSONArray("heart_rate");
        assertEquals(2, hr.length());
        assertEquals(62, hr.getJSONArray(0).getInt(1));
    }

    @Test
    public void testEmptyDay() {
        final DailyHealthData data = new DailyHealthData("2026-12-16", "UTC", 0);
        assertTrue(data.isEmpty());
        assertEquals("gb-daily-2026-12-16", data.dTag("gb-daily-"));
    }
}
