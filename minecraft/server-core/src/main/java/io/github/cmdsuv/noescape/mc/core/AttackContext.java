package io.github.cmdsuv.noescape.mc.core;

import io.github.cmdsuv.noescape.mc.core.geom.Box;

import java.util.List;
import java.util.UUID;

/**
 * One attack ({@code ServerboundInteractPacket} with the ATTACK action).
 *
 * @param nanos            network receive time ({@link System#nanoTime()})
 * @param targetPlayer     the attacked player, or {@code null} for a non-player entity; for players the engine
 *                         uses its own latency-compensated position history of the target
 * @param targetBoxes      for non-player targets: the target's current bounding box and, if known, the boxes of
 *                         its last few server positions (the attacker sees an interpolated position)
 * @param interactionRange the attacker's {@code entity_interaction_range} attribute (3.0 survival)
 * @param eyeHeight        the attacker's eye height for its pose (1.62 standing, 1.27 sneaking, 0.4 swimming)
 * @param pingMillis       the attacker's round-trip latency as the server measures it
 */
public record AttackContext(long nanos, UUID targetPlayer, List<Box> targetBoxes, double interactionRange,
                            double eyeHeight, int pingMillis) {

    public static final double DEFAULT_RANGE = 3.0;
    public static final double STANDING_EYE_HEIGHT = 1.62;

    public AttackContext {
        targetBoxes = targetBoxes == null ? List.of() : List.copyOf(targetBoxes);
        if (targetPlayer == null && targetBoxes.isEmpty()) {
            throw new IllegalArgumentException("an attack needs a target player or target boxes");
        }
    }

    public static AttackContext player(long nanos, UUID target, int pingMillis) {
        return new AttackContext(nanos, target, List.of(), DEFAULT_RANGE, STANDING_EYE_HEIGHT, pingMillis);
    }

    public static AttackContext entity(long nanos, List<Box> boxes, int pingMillis) {
        return new AttackContext(nanos, null, boxes, DEFAULT_RANGE, STANDING_EYE_HEIGHT, pingMillis);
    }

    public AttackContext withRange(double range) {
        return new AttackContext(nanos, targetPlayer, targetBoxes, range, eyeHeight, pingMillis);
    }

    public AttackContext withEyeHeight(double eye) {
        return new AttackContext(nanos, targetPlayer, targetBoxes, interactionRange, eye, pingMillis);
    }
}
