package io.github.cmdsuv.noescape.mc.core;

import java.util.Arrays;
import java.util.Locale;

/**
 * Mouse-step consistency. Vanilla turns the camera by {@code mouseCounts * step} with
 * {@code step = (sensitivity * 0.6 + 0.2)^3 * 8 * 0.15} degrees, so every pitch change of a mouse player is an
 * integer multiple of one step (at least {@value #MIN_STEP} degrees). Rotations computed by an aim assist are
 * arbitrary reals. The check is weak: trackpads with fractional deltas, controllers, cinematic camera and
 * sensitivity changes break the pattern legitimately.
 */
final class RotationCheck {

    /** Smallest vanilla step (sensitivity 0%). */
    static final double MIN_STEP = 0.2 * 0.2 * 0.2 * 8.0 * 0.15;

    private static final double MIN_DELTA = 1.0e-3;
    private static final double MAX_DELTA = 10.0;
    private static final double PITCH_CLAMP_MARGIN = 89.5;
    private static final int MAX_DIVISOR = 2000;
    private static final double FIT_RATIO = 0.9;

    private final EngineConfig config;
    private final Evidence evidence;
    private final Buffer buffer = new Buffer();
    private final double[] window;
    private int count;

    private boolean known;
    private float yaw;
    private float pitch;

    RotationCheck(EngineConfig config, Evidence evidence) {
        this.config = config;
        this.evidence = evidence;
        this.window = new double[config.gcdWindow()];
    }

    boolean known() {
        return known;
    }

    float yaw() {
        return yaw;
    }

    float pitch() {
        return pitch;
    }

    /**
     * @param sample whether the change may be analysed (false while a teleport is pending or confirmed, or while
     *               the player is scoping)
     */
    void onRotation(float newYaw, float newPitch, boolean sample, long nanos, Findings out) {
        if (known && sample) {
            double delta = Math.abs((double) newPitch - (double) pitch);
            boolean clamped = Math.abs(newPitch) >= PITCH_CLAMP_MARGIN || Math.abs(pitch) >= PITCH_CLAMP_MARGIN;
            if (!clamped && delta >= MIN_DELTA && delta <= MAX_DELTA) {
                window[count++] = delta;
                if (count == window.length) {
                    evaluate(nanos, out);
                    count = 0;
                }
            }
        } else if (!sample) {
            count = 0;
        }
        known = true;
        yaw = newYaw;
        pitch = newPitch;
    }

    void reset() {
        known = false;
        count = 0;
    }

    private void evaluate(long nanos, Findings out) {
        double[] deltas = Arrays.copyOf(window, count);
        Arrays.sort(deltas);
        double bestFit = 0.0;
        for (int divisor = 1; divisor <= MAX_DIVISOR; divisor++) {
            double step = deltas[0] / divisor;
            if (step < MIN_STEP * 0.95) {
                break;
            }
            bestFit = Math.max(bestFit, fit(deltas, step));
            if (bestFit >= FIT_RATIO) {
                buffer.pass(0.5);
                return;
            }
        }
        if (buffer.fail(1.0, config.gcdBufferLimit())) {
            evidence.flag(CheckType.ROTATION_GCD, String.format(Locale.ROOT,
                    "only %.0f%% of %d pitch changes share a mouse step", bestFit * 100.0, deltas.length),
                    nanos, out);
        }
    }

    /** Fraction of deltas within float noise of an integer multiple of a step refined from {@code step}. */
    static double fit(double[] sortedDeltas, double step) {
        double sumDelta = 0.0;
        double sumCounts = 0.0;
        double refined = step;
        for (double d : sortedDeltas) {
            long k = Math.round(d / refined);
            if (k < 1) {
                return 0.0;
            }
            sumDelta += d;
            sumCounts += k;
            refined = sumDelta / sumCounts;
        }
        int fits = 0;
        for (double d : sortedDeltas) {
            long k = Math.round(d / refined);
            double tolerance = 5.0e-5 + 1.0e-6 * k;
            if (k >= 1 && Math.abs(d - k * refined) <= tolerance) {
                fits++;
            }
        }
        return fits / (double) sortedDeltas.length;
    }
}
