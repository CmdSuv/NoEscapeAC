package io.github.cmdsuv.noescape.mc.core;

import java.util.Set;
import java.util.UUID;

/**
 * Independent checks agreed within the evidence window: the signal the adapter should act on (kick, ban,
 * staff review). Emitted at most once per {@link EngineConfig#corroborationCooldownNanos()}.
 *
 * @param checks the distinct checks that flagged within the window
 * @param weight sum of their {@link CheckType.Strength} weights
 */
public record Corroboration(UUID player, Set<CheckType> checks, double weight, long nanos) {
}
