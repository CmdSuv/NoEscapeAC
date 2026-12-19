package io.github.cmdsuv.noescape.mc.core;

import io.github.cmdsuv.noescape.mc.core.sim.Harness;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Random;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RotationAndClickTest {

    private static final long TICK = 50_000_000L;

    private final Harness.Recorder recorder = new Harness.Recorder();
    private final CheckEngine engine = new CheckEngine(EngineConfig.defaults(), recorder);
    private final UUID id = UUID.randomUUID();

    RotationAndClickTest() {
        engine.join(id);
    }

    private void rotate(long nanos, float yaw, float pitch) {
        engine.onMovement(id, MovementPacket.rotation(nanos, yaw, pitch, true),
                MovementContext.builder().serverOnGround(true).build());
    }

    /** Vanilla {@code MouseHandler.turnPlayer} + {@code Entity.turn} for whole mouse counts. */
    private static float[] turn(float yaw, float pitch, double sensitivity, long dx, long dy) {
        double d = sensitivity * (double) 0.6f + (double) 0.2f;
        double f = d * d * d * 8.0;
        float newPitch = pitch + (float) (dy * f) * 0.15f;
        float newYaw = yaw + (float) (dx * f) * 0.15f;
        newPitch = Math.max(-90.0f, Math.min(90.0f, newPitch));
        return new float[] {newYaw, newPitch};
    }

    @ParameterizedTest
    @ValueSource(doubles = {0.0, 0.1, 0.35, 0.5, 0.77, 1.0})
    void mouseRotationsShareTheSensitivityStep(double sensitivity) {
        Random r = new Random(Double.doubleToLongBits(sensitivity));
        float yaw = 0;
        float pitch = 0;
        long t = 1_000_000_000L;
        for (int i = 0; i < 4000; i++) {
            long dx = Math.round(r.nextGaussian() * 30);
            long dy = r.nextInt(4) == 0 ? Math.round(r.nextGaussian() * 25) : r.nextInt(5) - 2;
            float[] next = turn(yaw, pitch, sensitivity, dx, dy);
            yaw = next[0];
            pitch = next[1];
            t += TICK;
            rotate(t, yaw, pitch);
        }
        assertEquals(0, recorder.count(CheckType.ROTATION_GCD), recorder::describe);
    }

    @Test
    void smoothAimAssistIsFlagged() {
        Random r = new Random(9);
        float yaw = 0;
        float pitch = 0;
        long t = 1_000_000_000L;
        float targetYaw = 40;
        float targetPitch = 10;
        for (int i = 0; i < 2000; i++) {
            if (i % 30 == 0) {
                targetYaw = (float) (r.nextDouble() * 360 - 180);
                targetPitch = (float) (r.nextDouble() * 60 - 30);
            }
            yaw += (targetYaw - yaw) * 0.3f;
            pitch += (targetPitch - pitch) * 0.3f + (float) (r.nextGaussian() * 0.01);
            t += TICK;
            rotate(t, yaw, pitch);
        }
        assertTrue(recorder.count(CheckType.ROTATION_GCD) > 0);
    }

    @Test
    void spyglassScopingIsNotSampled() {
        Random r = new Random(4);
        float yaw = 0;
        float pitch = 0;
        long t = 1_000_000_000L;
        MovementContext scoping = MovementContext.builder().serverOnGround(true).exempt(Exemption.SCOPING).build();
        for (int i = 0; i < 2000; i++) {
            pitch += (float) (r.nextGaussian() * 0.3);
            t += TICK;
            engine.onMovement(id, MovementPacket.rotation(t, yaw, pitch, true), scoping);
        }
        assertEquals(0, recorder.count(CheckType.ROTATION_GCD));
    }

    @Test
    void butterflyBurstsAreTolerated() {
        Random r = new Random(3);
        long t = 1_000_000_000L;
        for (int burst = 0; burst < 20; burst++) {
            for (int c = 0; c < 15; c++) {
                t += (long) ((40 + r.nextGaussian() * 8) * 1_000_000L);
                engine.onClick(id, t);
            }
            t += 2_000_000_000L;
        }
        assertEquals(0, recorder.count(CheckType.CLICK_RATE), recorder::describe);
    }

    @Test
    void sustainedClickRateAboveTheLimitIsFlagged() {
        long t = 1_000_000_000L;
        for (int c = 0; c < 200; c++) {
            t += 38_000_000L + (c % 5) * 1_000_000L;
            engine.onClick(id, t);
        }
        assertTrue(recorder.count(CheckType.CLICK_RATE) > 0);
    }

    @Test
    void humanClickingIsNotAnAutoclicker() {
        Random r = new Random(5);
        long t = 1_000_000_000L;
        for (int c = 0; c < 1000; c++) {
            // A human at ~10 CPS, quantised to 50 ms client ticks, plus a few ms of network jitter.
            double intended = 100 + r.nextGaussian() * 20;
            long ticks = Math.max(1, Math.round(intended / 50.0));
            t += ticks * 50_000_000L + (long) (r.nextGaussian() * 3_000_000L);
            engine.onClick(id, t);
        }
        assertEquals(0, recorder.count(CheckType.CLICK_CONSISTENCY), recorder::describe);
        assertEquals(0, recorder.count(CheckType.CLICK_RATE));
    }

    @Test
    void fixedDelayAutoclickerIsFlagged() {
        Random r = new Random(6);
        long t = 1_000_000_000L;
        for (int c = 0; c < 300; c++) {
            t += 100_000_000L + (long) (r.nextGaussian() * 500_000L);
            engine.onClick(id, t);
        }
        assertTrue(recorder.count(CheckType.CLICK_CONSISTENCY) > 0);
    }

    @Test
    void weakChecksAloneNeverCorroborate() {
        Random r = new Random(7);
        long t = 1_000_000_000L;
        float pitch = 0;
        for (int i = 0; i < 3000; i++) {
            t += 40_000_000L;
            engine.onClick(id, t);
            pitch += (float) (r.nextGaussian() * 0.37);
            rotate(t, 0, pitch);
        }
        assertTrue(recorder.count(CheckType.CLICK_RATE) + recorder.count(CheckType.CLICK_CONSISTENCY)
                + recorder.count(CheckType.ROTATION_GCD) > 0);
        assertTrue(recorder.corroborations.isEmpty(), "weak checks must not corroborate on their own");
    }
}
