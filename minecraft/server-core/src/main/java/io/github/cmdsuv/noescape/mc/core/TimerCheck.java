package io.github.cmdsuv.noescape.mc.core;

import java.util.Locale;

/**
 * Balance timer: every client tick adds 50 ms, real time between ticks subtracts it. A client that ticks faster
 * than real time accumulates a positive balance. Network delay only shifts when ticks arrive, so a legitimate
 * balance stays near the difference between the latency at the anchor tick and now.
 *
 * <p>The negative side is clamped (a client cannot bank unlimited time by lagging), but the clamped-away amount is
 * kept as decaying lag credit: after a lag spike the queued ticks arrive in a burst, and the credit absorbs that
 * burst instead of flagging it. Each overflow re-anchors the balance, and a flag needs two overflows close together.
 */
final class TimerCheck {

    private static final double BUFFER_LIMIT = 1.0;
    private static final double BUFFER_DECAY_PER_TICK = 0.005;

    private final EngineConfig config;
    private final Evidence evidence;
    private final Buffer buffer = new Buffer();

    private boolean started;
    private long lastNanos;
    private long ticks;
    private double balance;
    private double lagCredit;

    TimerCheck(EngineConfig config, Evidence evidence) {
        this.config = config;
        this.evidence = evidence;
    }

    void onClientTick(long nanos, Findings out) {
        if (!started) {
            started = true;
            lastNanos = nanos;
            return;
        }
        long elapsed = Math.max(0L, nanos - lastNanos);
        lastNanos = nanos;
        ticks++;

        balance += Physics.TICK_NANOS - elapsed;
        lagCredit = Math.max(0.0, lagCredit - elapsed * config.timerLagCreditDecay());
        double floor = -config.timerMaxNegativeNanos();
        if (balance < floor) {
            lagCredit += floor - balance;
            balance = floor;
        }
        if (balance > 0.0 && lagCredit > 0.0) {
            double used = Math.min(balance, lagCredit);
            balance -= used;
            lagCredit -= used;
        }

        if (ticks <= config.timerWarmupTicks()) {
            // Login and world loading deliver ticks in bursts; anchor at the end of the warmup instead.
            balance = Math.min(balance, 0.0);
            return;
        }
        if (balance > config.timerThresholdNanos()) {
            double ahead = balance / 1.0e6;
            balance = 0.0;
            if (buffer.fail(1.0, BUFFER_LIMIT)) {
                evidence.flag(CheckType.TIMER, String.format(Locale.ROOT,
                        "client is %.0f ms ahead of real time", ahead), nanos, out);
            }
        } else {
            buffer.pass(BUFFER_DECAY_PER_TICK);
        }
    }

    /** Teleports, respawns and world changes pause the client; start a fresh anchor. */
    void reset() {
        started = false;
        ticks = 0;
        balance = 0.0;
        lagCredit = 0.0;
    }
}
