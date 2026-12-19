package io.github.cmdsuv.noescape.mc.core;

import java.util.concurrent.TimeUnit;

/**
 * Tuning for {@link CheckEngine}. The defaults are chosen so that vanilla 1.21 movement and combat, under the
 * latency the tests simulate, never flags; loosen them before tightening anything.
 */
public record EngineConfig(
        /* movement */
        double horizontalTolerance,
        double verticalTolerance,
        double smallMoveThreshold,
        int graceTicks,
        long velocityWindowNanos,
        long attributeWindowNanos,
        double movementBufferLimit,
        double movementBufferDecay,
        double setbackHorizontalOffense,
        double setbackVerticalOffense,
        double immediateHorizontalOffense,
        double immediateVerticalOffense,
        long teleportTimeoutNanos,
        /* timer */
        long timerThresholdNanos,
        long timerMaxNegativeNanos,
        double timerLagCreditDecay,
        int timerWarmupTicks,
        /* combat */
        double hitboxExpansion,
        double reachTolerance,
        long reachHistoryMarginNanos,
        double lookBufferLimit,
        /* rotation */
        int gcdWindow,
        double gcdBufferLimit,
        /* clicks */
        double maxCps,
        int consistencyWindow,
        double consistencyMinCps,
        double consistencyMaxStdDevMillis,
        /* evidence */
        double vlDecayPerSecond,
        long corroborationWindowNanos,
        int corroborationMinChecks,
        double corroborationMinWeight,
        long corroborationCooldownNanos) {

    public static EngineConfig defaults() {
        return builder().build();
    }

    public static Builder builder() {
        return new Builder();
    }

    /** Mutable builder with the documented defaults; not thread safe. */
    public static final class Builder {
        private double horizontalTolerance = 1.0e-3;
        private double verticalTolerance = 1.0e-3;
        private double smallMoveThreshold = 0.03;
        private int graceTicks = 20;
        private long velocityWindowNanos = TimeUnit.MILLISECONDS.toNanos(2000);
        private long attributeWindowNanos = TimeUnit.MILLISECONDS.toNanos(1500);
        private double movementBufferLimit = 2.0;
        private double movementBufferDecay = 0.05;
        private double setbackHorizontalOffense = 0.05;
        private double setbackVerticalOffense = 0.1;
        private double immediateHorizontalOffense = 0.3;
        private double immediateVerticalOffense = 0.3;
        private long teleportTimeoutNanos = TimeUnit.SECONDS.toNanos(15);
        private long timerThresholdNanos = TimeUnit.MILLISECONDS.toNanos(150);
        private long timerMaxNegativeNanos = TimeUnit.MILLISECONDS.toNanos(1000);
        private double timerLagCreditDecay = 0.5;
        private int timerWarmupTicks = 40;
        private double hitboxExpansion = 0.1;
        private double reachTolerance = 0.03;
        private long reachHistoryMarginNanos = TimeUnit.MILLISECONDS.toNanos(400);
        private double lookBufferLimit = 2.0;
        private int gcdWindow = 40;
        private double gcdBufferLimit = 2.0;
        private double maxCps = 22.0;
        private int consistencyWindow = 50;
        private double consistencyMinCps = 8.0;
        private double consistencyMaxStdDevMillis = 3.0;
        private double vlDecayPerSecond = 0.05;
        private long corroborationWindowNanos = TimeUnit.SECONDS.toNanos(120);
        private int corroborationMinChecks = 2;
        private double corroborationMinWeight = 2.0;
        private long corroborationCooldownNanos = TimeUnit.SECONDS.toNanos(60);

        private Builder() {
        }

        public Builder horizontalTolerance(double v) { horizontalTolerance = v; return this; }
        public Builder verticalTolerance(double v) { verticalTolerance = v; return this; }
        public Builder smallMoveThreshold(double v) { smallMoveThreshold = v; return this; }
        public Builder graceTicks(int v) { graceTicks = v; return this; }
        public Builder velocityWindowMillis(long v) { velocityWindowNanos = TimeUnit.MILLISECONDS.toNanos(v); return this; }
        public Builder attributeWindowMillis(long v) { attributeWindowNanos = TimeUnit.MILLISECONDS.toNanos(v); return this; }
        public Builder movementBufferLimit(double v) { movementBufferLimit = v; return this; }
        public Builder movementBufferDecay(double v) { movementBufferDecay = v; return this; }
        public Builder setbackHorizontalOffense(double v) { setbackHorizontalOffense = v; return this; }
        public Builder setbackVerticalOffense(double v) { setbackVerticalOffense = v; return this; }
        public Builder immediateHorizontalOffense(double v) { immediateHorizontalOffense = v; return this; }
        public Builder immediateVerticalOffense(double v) { immediateVerticalOffense = v; return this; }
        public Builder teleportTimeoutMillis(long v) { teleportTimeoutNanos = TimeUnit.MILLISECONDS.toNanos(v); return this; }
        public Builder timerThresholdMillis(long v) { timerThresholdNanos = TimeUnit.MILLISECONDS.toNanos(v); return this; }
        public Builder timerMaxNegativeMillis(long v) { timerMaxNegativeNanos = TimeUnit.MILLISECONDS.toNanos(v); return this; }
        public Builder timerLagCreditDecay(double v) { timerLagCreditDecay = v; return this; }
        public Builder timerWarmupTicks(int v) { timerWarmupTicks = v; return this; }
        public Builder hitboxExpansion(double v) { hitboxExpansion = v; return this; }
        public Builder reachTolerance(double v) { reachTolerance = v; return this; }
        public Builder reachHistoryMarginMillis(long v) { reachHistoryMarginNanos = TimeUnit.MILLISECONDS.toNanos(v); return this; }
        public Builder lookBufferLimit(double v) { lookBufferLimit = v; return this; }
        public Builder gcdWindow(int v) { gcdWindow = v; return this; }
        public Builder gcdBufferLimit(double v) { gcdBufferLimit = v; return this; }
        public Builder maxCps(double v) { maxCps = v; return this; }
        public Builder consistencyWindow(int v) { consistencyWindow = v; return this; }
        public Builder consistencyMinCps(double v) { consistencyMinCps = v; return this; }
        public Builder consistencyMaxStdDevMillis(double v) { consistencyMaxStdDevMillis = v; return this; }
        public Builder vlDecayPerSecond(double v) { vlDecayPerSecond = v; return this; }
        public Builder corroborationWindowMillis(long v) { corroborationWindowNanos = TimeUnit.MILLISECONDS.toNanos(v); return this; }
        public Builder corroborationMinChecks(int v) { corroborationMinChecks = v; return this; }
        public Builder corroborationMinWeight(double v) { corroborationMinWeight = v; return this; }
        public Builder corroborationCooldownMillis(long v) { corroborationCooldownNanos = TimeUnit.MILLISECONDS.toNanos(v); return this; }

        public EngineConfig build() {
            if (gcdWindow < 8 || consistencyWindow < 10) {
                throw new IllegalArgumentException("analysis windows are too small to be meaningful");
            }
            return new EngineConfig(horizontalTolerance, verticalTolerance, smallMoveThreshold, graceTicks,
                    velocityWindowNanos, attributeWindowNanos, movementBufferLimit, movementBufferDecay,
                    setbackHorizontalOffense, setbackVerticalOffense, immediateHorizontalOffense,
                    immediateVerticalOffense, teleportTimeoutNanos, timerThresholdNanos,
                    timerMaxNegativeNanos, timerLagCreditDecay, timerWarmupTicks, hitboxExpansion, reachTolerance,
                    reachHistoryMarginNanos, lookBufferLimit, gcdWindow, gcdBufferLimit, maxCps, consistencyWindow,
                    consistencyMinCps, consistencyMaxStdDevMillis, vlDecayPerSecond, corroborationWindowNanos,
                    corroborationMinChecks, corroborationMinWeight, corroborationCooldownNanos);
        }
    }
}
