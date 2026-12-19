package io.github.cmdsuv.noescape.mc.core;

/** Leaky bucket that turns single failures into a flag only when they repeat. Not thread safe. */
final class Buffer {

    private double value;

    /** Adds {@code amount} and reports whether the bucket now exceeds {@code limit}. */
    boolean fail(double amount, double limit) {
        value = Math.min(value + amount, limit * 2.0 + amount);
        return value > limit;
    }

    void pass(double decay) {
        value = Math.max(0.0, value - decay);
    }

    void reset() {
        value = 0.0;
    }

    double value() {
        return value;
    }
}
