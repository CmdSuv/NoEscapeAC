package io.github.cmdsuv.noescape.mc.core;

import io.github.cmdsuv.noescape.mc.core.geom.Box;
import io.github.cmdsuv.noescape.mc.core.geom.Vec3;
import io.github.cmdsuv.noescape.mc.core.sim.Harness;
import io.github.cmdsuv.noescape.mc.core.sim.TestWorld;
import io.github.cmdsuv.noescape.mc.core.sim.VanillaSim.Input;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.util.ArrayList;
import java.util.List;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** A strafing target and an attacker that sees it through latency and interpolation. */
class CombatCheckTest {

    private record Sample(long nanos, Vec3 position) {
    }

    private static final class Duel {
        final Harness.Recorder recorder = new Harness.Recorder();
        final CheckEngine engine = new CheckEngine(EngineConfig.defaults(), recorder);
        final Harness target;
        final Harness attacker;
        final int attackerLatencyMillis;
        final List<Sample> targetTrail = new ArrayList<>();
        final Random random;
        final double near;
        final double far;
        float strafeDirection = 1;
        int attacks;
        int cancelled;

        Duel(long seed, int targetLatency, int attackerLatency) {
            this(seed, targetLatency, attackerLatency, 2.9, 3.4);
        }

        Duel(long seed, int targetLatency, int attackerLatency, double near, double far) {
            this.near = near;
            this.far = far;
            TestWorld world = TestWorld.flat();
            random = new Random(seed);
            target = new Harness(world, 0.5, 0.0, 3.6, seed, targetLatency, 15, EngineConfig.defaults(), recorder,
                    engine);
            attacker = new Harness(world, 0.5, 0.0, 0.5, seed + 1, attackerLatency, 15, EngineConfig.defaults(),
                    recorder, engine);
            attackerLatencyMillis = attackerLatency;
        }

        /** Where the attacker's client draws the target: server state one latency ago, lagged by interpolation. */
        Vec3 perceivedTarget() {
            long seenAt = attacker.clientNanos() - attackerLatencyMillis * 1_000_000L - 100_000_000L;
            Vec3 seen = targetTrail.isEmpty() ? target.sim.position() : targetTrail.get(0).position();
            for (Sample s : targetTrail) {
                if (s.nanos() <= seenAt) {
                    seen = s.position();
                }
            }
            return seen;
        }

        void tick(Input targetInput, boolean attack, double maxRange, float yawOffset) {
            target.tick(targetInput);
            targetTrail.add(new Sample(target.serverNanos(), target.sim.position()));
            Vec3 seen = perceivedTarget();
            Vec3 eye = attacker.sim.position().add(0.0, 1.62, 0.0);
            Box box = Box.ofEntity(seen.x(), seen.y(), seen.z(), 0.6, 1.8);
            Vec3 center = new Vec3(seen.x(), seen.y() + 0.9, seen.z());
            double dx = center.x() - eye.x();
            double dy = center.y() - eye.y();
            double dz = center.z() - eye.z();
            float yaw = (float) Math.toDegrees(Math.atan2(-dx, dz)) + yawOffset;
            float pitch = (float) -Math.toDegrees(Math.atan2(dy, Math.hypot(dx, dz)));
            // A mouse player: the camera moves in whole mouse counts of the sensitivity step (sensitivity 50%).
            double f = Math.pow(0.5 * (double) 0.6f + (double) 0.2f, 3) * 8.0;
            float step = (float) f * 0.15f;
            long yawCounts = Math.round((yaw - attacker.sim.yaw) / step);
            long pitchCounts = Math.round((pitch - attacker.sim.pitch) / step);
            float aimedYaw = attacker.sim.yaw + (float) (yawCounts * f) * 0.15f;
            attacker.sim.pitch = attacker.sim.pitch + (float) (pitchCounts * f) * 0.15f;
            attacker.sim.yaw = aimedYaw;
            if (attack && box.distanceTo(eye) <= maxRange) {
                attacks++;
                AttackResult r = attacker.attack(n -> AttackContext.player(n, target.id, attackerLatencyMillis * 2));
                if (r == AttackResult.CANCEL) {
                    cancelled++;
                }
            }
            attacker.tick(Input.idle(aimedYaw));
        }

        /** Keeps the target between {@code near} and {@code far} blocks away, strafing sideways and hopping. */
        Input strafe(int i) {
            double x = target.sim.x;
            double z = target.sim.z;
            if (x < -1.0) {
                strafeDirection = -1;
            } else if (x > 2.0) {
                strafeDirection = 1;
            }
            float forward = z > far ? 1 : (z < near ? -1 : 0);
            return new Input(forward, strafeDirection, i % 23 == 0, false, 180);
        }
    }

    @ParameterizedTest
    @CsvSource({"1, 30, 30", "2, 80, 120", "3, 150, 60", "4, 40, 250"})
    void legitHitsAtTheEdgeOfRangeAreClean(long seed, int targetPing, int attackerPing) {
        Duel d = new Duel(seed, targetPing, attackerPing);
        for (int i = 0; i < 1200; i++) {
            d.tick(d.strafe(i), i % 3 == 0, 2.98, 0.0f);
        }
        assertTrue(d.attacks > 100, "the scenario should produce attacks: " + d.attacks);
        assertTrue(d.recorder.violations.isEmpty(), d.recorder::describe);
        assertEquals(0, d.cancelled);
    }

    @Test
    void reachIsFlaggedAndCancelled() {
        Duel d = new Duel(5, 50, 50, 3.9, 4.4);
        for (int i = 0; i < 600; i++) {
            d.tick(d.strafe(i), i % 3 == 0, 3.8, 0.0f);
        }
        assertTrue(d.recorder.count(CheckType.REACH) > 0, d.recorder::describe);
        assertTrue(d.cancelled > 0);
    }

    @Test
    void attackingWithoutLookingIsFlagged() {
        Duel d = new Duel(6, 50, 50);
        for (int i = 0; i < 600; i++) {
            d.tick(d.strafe(i), i % 3 == 0, 2.9, 110.0f);
        }
        assertTrue(d.recorder.count(CheckType.LOOK) > 0, d.recorder::describe);
        assertEquals(0, d.recorder.count(CheckType.REACH), d.recorder::describe);
    }

    @Test
    void nonPlayerTargetsUseTheBoxesTheAdapterSends() {
        Harness.Recorder recorder = new Harness.Recorder();
        Harness attacker = new Harness(TestWorld.flat(), 0.5, 0.0, 0.5, 7, 50, 0, EngineConfig.defaults(), recorder,
                null);
        attacker.run(5, i -> Input.idle(0));
        Box zombie = Box.ofEntity(0.5, 0.0, 3.0, 0.6, 1.95);
        assertEquals(AttackResult.ALLOW, attacker.attack(n -> AttackContext.entity(n, List.of(zombie), 100)));
        Box far = Box.ofEntity(0.5, 0.0, 5.0, 0.6, 1.95);
        assertEquals(AttackResult.CANCEL, attacker.attack(n -> AttackContext.entity(n, List.of(far), 100)));
        Box creativeReach = Box.ofEntity(0.5, 0.0, 5.0, 0.6, 1.95);
        assertEquals(AttackResult.ALLOW,
                attacker.attack(n -> AttackContext.entity(n, List.of(creativeReach), 100).withRange(5.0)));
    }
}
