package io.github.cmdsuv.noescape.mc.core;

import java.util.UUID;

/**
 * A check failed beyond its buffer.
 *
 * @param vl     the check's violation level after this flag (decays over time)
 * @param detail a short human-readable explanation with the measured and allowed values
 */
public record Violation(UUID player, CheckType check, double vl, String detail, long nanos) {
}
