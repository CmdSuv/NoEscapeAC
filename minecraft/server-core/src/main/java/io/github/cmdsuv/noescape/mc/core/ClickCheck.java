package io.github.cmdsuv.noescape.mc.core;

import java.util.ArrayDeque;
import java.util.Locale;

/**
 * Attack-click rate and regularity. The adapter reports a click for every left click that is not part of digging
 * or using an item: an attack, or an arm swing without a preceding dig or use action in the same tick.
 */
final class ClickCheck {

    private static final long SECOND = 1_000_000_000L;
    private static final double RATE_BUFFER_LIMIT = 10.0;
    private static final double RATE_BUFFER_DECAY = 0.5;

    private final EngineConfig config;
    private final Evidence evidence;
    private final Buffer rateBuffer = new Buffer();
    private final ArrayDeque<Long> lastSecond = new ArrayDeque<>();
    private final long[] intervals;
    private int intervalCount;
    private boolean hasLast;
    private long lastClick;

    ClickCheck(EngineConfig config, Evidence evidence) {
        this.config = config;
        this.evidence = evidence;
        this.intervals = new long[config.consistencyWindow()];
    }

    void onClick(long nanos, Findings out) {
        lastSecond.addLast(nanos);
        while (!lastSecond.isEmpty() && nanos - lastSecond.peekFirst() >= SECOND) {
            lastSecond.pollFirst();
        }
        int cps = lastSecond.size();
        if (cps > config.maxCps()) {
            if (rateBuffer.fail(1.0, RATE_BUFFER_LIMIT)) {
                evidence.flag(CheckType.CLICK_RATE, String.format(Locale.ROOT,
                        "%d clicks in the last second (max %.0f)", cps, config.maxCps()), nanos, out);
                rateBuffer.reset();
            }
        } else {
            rateBuffer.pass(RATE_BUFFER_DECAY);
        }

        if (hasLast) {
            long interval = nanos - lastClick;
            if (interval >= SECOND || interval < 0) {
                intervalCount = 0;
            } else {
                intervals[intervalCount++] = interval;
                if (intervalCount == intervals.length) {
                    evaluateConsistency(nanos, out);
                    intervalCount = 0;
                }
            }
        }
        hasLast = true;
        lastClick = nanos;
    }

    private void evaluateConsistency(long nanos, Findings out) {
        double mean = 0.0;
        for (long i : intervals) {
            mean += i;
        }
        mean /= intervals.length;
        double variance = 0.0;
        for (long i : intervals) {
            double d = i - mean;
            variance += d * d;
        }
        double stdDevMillis = Math.sqrt(variance / intervals.length) / 1.0e6;
        double cps = 1.0e9 / mean;
        if (cps >= config.consistencyMinCps() && stdDevMillis < config.consistencyMaxStdDevMillis()) {
            evidence.flag(CheckType.CLICK_CONSISTENCY, String.format(Locale.ROOT,
                    "%d clicks at %.1f CPS with %.2f ms deviation", intervals.length + 1, cps, stdDevMillis),
                    nanos, out);
        }
    }
}
