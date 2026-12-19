package io.github.cmdsuv.noescape.mc.core;

import io.github.cmdsuv.noescape.mc.core.geom.Box;
import io.github.cmdsuv.noescape.mc.core.geom.Vec3;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Reach and look checks for one attacker.
 *
 * <p>Reach: the client attacks during its tick, before it moves, so the eye is at the last position it reported
 * (the one before is accepted too). The target is wherever the attacker may have seen it within its latency
 * window: the union of consecutive server boxes, inflated by {@link EngineConfig#hitboxExpansion()}.
 *
 * <p>Look: the crosshair ray of the rotation at the attack, or of the rotation in the next movement packet, must
 * hit one of those boxes. It is resolved when the next movement packet arrives.
 */
final class CombatCheck {

    private static final double REACH_BUFFER_LIMIT = 1.0;
    private static final double REACH_BUFFER_DECAY = 0.1;
    private static final double LOOK_RAY_LENGTH = 8.0;

    private record PendingLook(List<Vec3> eyes, List<Box> boxes, float yaw, float pitch, long nanos) {
    }

    private final EngineConfig config;
    private final Evidence evidence;
    private final Buffer reachBuffer = new Buffer();
    private final Buffer lookBuffer = new Buffer();
    private final List<PendingLook> pending = new ArrayList<>();

    CombatCheck(EngineConfig config, Evidence evidence) {
        this.config = config;
        this.evidence = evidence;
    }

    AttackResult onAttack(AttackContext ctx, List<Box> targetBoxes, List<Vec3> feet, RotationCheck rotation,
                          Findings out) {
        if (feet.isEmpty() || targetBoxes.isEmpty()) {
            return AttackResult.ALLOW;
        }
        List<Vec3> eyes = new ArrayList<>(feet.size());
        for (Vec3 f : feet) {
            eyes.add(f.add(0.0, ctx.eyeHeight(), 0.0));
        }
        List<Box> boxes = new ArrayList<>(targetBoxes.size());
        for (Box b : targetBoxes) {
            boxes.add(b.inflate(config.hitboxExpansion()));
        }

        double distance = Double.POSITIVE_INFINITY;
        for (Vec3 eye : eyes) {
            for (Box b : boxes) {
                distance = Math.min(distance, b.distanceTo(eye));
            }
        }
        double limit = ctx.interactionRange() + config.reachTolerance();
        AttackResult result = AttackResult.ALLOW;
        if (distance > limit) {
            result = AttackResult.CANCEL;
            if (reachBuffer.fail(1.0, REACH_BUFFER_LIMIT)) {
                evidence.flag(CheckType.REACH, String.format(Locale.ROOT,
                        "hit from %.3f blocks, range %.2f", distance, ctx.interactionRange()), ctx.nanos(), out);
            }
        } else {
            reachBuffer.pass(REACH_BUFFER_DECAY);
        }

        if (rotation.known()) {
            pending.add(new PendingLook(eyes, boxes, rotation.yaw(), rotation.pitch(), ctx.nanos()));
        }
        return result;
    }

    /** Called with the rotation of the attacker's next movement packet (unchanged if the packet has none). */
    void resolve(float yaw, float pitch, Findings out) {
        if (pending.isEmpty()) {
            return;
        }
        for (PendingLook look : pending) {
            if (hits(look, look.yaw(), look.pitch()) || hits(look, yaw, pitch)) {
                lookBuffer.pass(0.25);
                continue;
            }
            if (lookBuffer.fail(1.0, config.lookBufferLimit())) {
                evidence.flag(CheckType.LOOK, String.format(Locale.ROOT,
                        "attacked without aiming at the target (yaw %.1f, pitch %.1f)", look.yaw(), look.pitch()),
                        look.nanos(), out);
            }
        }
        pending.clear();
    }

    void reset() {
        pending.clear();
    }

    private static boolean hits(PendingLook look, float yaw, float pitch) {
        Vec3 direction = Vec3.lookVector(yaw, pitch);
        for (Vec3 eye : look.eyes()) {
            for (Box b : look.boxes()) {
                if (b.rayIntersect(eye, direction, LOOK_RAY_LENGTH) >= 0.0) {
                    return true;
                }
            }
        }
        return false;
    }
}
