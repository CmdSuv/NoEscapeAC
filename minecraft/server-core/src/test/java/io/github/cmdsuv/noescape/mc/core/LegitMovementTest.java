package io.github.cmdsuv.noescape.mc.core;

import io.github.cmdsuv.noescape.mc.core.sim.Harness;
import io.github.cmdsuv.noescape.mc.core.sim.TestWorld;
import io.github.cmdsuv.noescape.mc.core.sim.VanillaSim.Input;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Vanilla movement, simulated tick by tick, must never flag or be set back. */
class LegitMovementTest {

    private static void assertClean(Harness h) {
        assertTrue(h.recorder.violations.isEmpty(), () -> "legit movement flagged:\n" + h.recorder.describe());
        assertEquals(0, h.setbacks, "legit movement was set back");
    }

    private static Harness flat(long seed) {
        return new Harness(TestWorld.flat(), 0.5, 0.0, 0.5, seed, 60, 20);
    }

    @Test
    void walkingAndSprinting() {
        Harness h = flat(1);
        h.run(60, i -> new Input(1, 0, false, false, 0));
        h.run(100, i -> new Input(1, 0, false, true, 0));
        h.run(100, i -> new Input(1, 1, false, true, 45));
        h.run(40, i -> Input.idle(45));
        assertTrue(h.sim.z > 30, "the simulated player should have moved: z=" + h.sim.z);
        assertClean(h);
    }

    @Test
    void sprintJumpingContinuously() {
        Harness h = flat(2);
        h.run(400, i -> new Input(1, 0, true, true, (i / 40) * 15.0f));
        assertClean(h);
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 1, 2})
    void sprintJumpingWithSpeedAndJumpBoost(int amplifier) {
        Harness h = flat(3 + amplifier);
        h.sim.speedAmplifier = amplifier;
        h.sim.jumpAmplifier = amplifier;
        h.run(400, i -> new Input(1, i % 7 == 0 ? 1 : 0, true, true, 90));
        assertClean(h);
    }

    @Test
    void fallingFromHeightAndSlowFalling() {
        TestWorld world = TestWorld.flat().fill(0, 0, 0, 0, 29, 0, TestWorld.Block.STONE);
        Harness h = new Harness(world, 0.5, 30.0, 0.5, 6, 40, 10);
        h.run(10, i -> new Input(1, 0, false, true, 0));
        h.run(80, i -> Input.idle(0));
        assertEquals(0.0, h.sim.y, 1.0e-9, "should have landed");
        Harness slow = new Harness(world, 0.5, 30.0, 0.5, 7, 40, 10);
        slow.sim.slowFalling = true;
        slow.run(10, i -> new Input(1, 0, false, true, 0));
        slow.run(400, i -> Input.idle(0));
        assertClean(h);
        assertClean(slow);
    }

    @Test
    void iceAndBlueIce() {
        TestWorld world = TestWorld.flat()
                .fill(-300, -1, 0, 300, -1, 150, TestWorld.Block.ICE)
                .fill(-300, -1, 150, 300, -1, 300, TestWorld.Block.BLUE_ICE);
        Harness h = new Harness(world, 0.5, 0.0, 1.5, 8, 50, 30);
        h.run(500, i -> new Input(1, 0, i % 3 != 0, true, 0));
        h.run(60, i -> Input.idle(0));
        assertTrue(h.sim.z > 150, "should have reached blue ice: z=" + h.sim.z);
        assertClean(h);
    }

    @Test
    void jumpingUnderALowCeiling() {
        TestWorld world = TestWorld.flat().fill(-200, 2, -200, 200, 2, 200, TestWorld.Block.STONE);
        Harness h = new Harness(world, 0.5, 0.0, 0.5, 9, 50, 10);
        h.run(300, i -> new Input(1, 0, true, true, 30));
        assertClean(h);
    }

    @Test
    void steppingOntoSlabsAndJumpingOntoBlocks() {
        TestWorld world = TestWorld.flat();
        for (int z = 4; z < 120; z += 6) {
            world.fill(-3, 0, z, 3, 0, z, TestWorld.Block.SLAB);
            world.fill(-3, 0, z + 3, 3, 0, z + 3, TestWorld.Block.STONE);
        }
        Harness h = new Harness(world, 0.5, 0.0, 0.5, 10, 50, 10);
        h.run(500, i -> new Input(1, 0, i % 20 > 12, i % 50 < 40, 0));
        assertClean(h);
    }

    @Test
    void walkingOffLedgesAndDroppingDown() {
        TestWorld world = new TestWorld();
        for (int step = 0; step < 12; step++) {
            world.fill(-3, -1 - step, step * 4, 3, -1 - step, step * 4 + 3, TestWorld.Block.STONE);
        }
        Harness h = new Harness(world, 0.5, 0.0, 0.5, 11, 50, 10);
        h.run(300, i -> new Input(1, 0, false, i % 30 < 20, 0));
        assertClean(h);
    }

    @Test
    void knockbackFromTheServer() {
        Harness h = flat(12);
        for (int hit = 0; hit < 15; hit++) {
            h.run(20, i -> new Input(1, 0, false, true, 0));
            h.knockback(0.0, 0.36, -0.42);
            h.run(25, i -> Input.idle(0));
        }
        assertClean(h);
    }

    @Test
    void serverTeleportsAreConfirmedAndRebased() {
        Harness h = flat(13);
        h.run(30, i -> new Input(1, 0, true, true, 0));
        h.engine.onTeleport(h.id, 100.5, 0.0, 100.5, h.serverNanos());
        h.sim.teleport(new io.github.cmdsuv.noescape.mc.core.geom.Vec3(100.5, 0.0, 100.5));
        h.run(60, i -> new Input(1, 0, true, true, 0));
        assertClean(h);
    }

    /** Random inputs over obstacles, with latency jitter: the main false-positive guard. */
    @ParameterizedTest
    @ValueSource(longs = {101, 202, 303, 404, 505, 606, 707, 808, 909, 1010})
    void randomInputFuzz(long seed) {
        Random r = new Random(seed);
        TestWorld world = TestWorld.flat();
        for (int i = 0; i < 400; i++) {
            int x = r.nextInt(120) - 60;
            int z = r.nextInt(120) - 60;
            TestWorld.Block b = switch (r.nextInt(5)) {
                case 0 -> TestWorld.Block.SLAB;
                case 1 -> TestWorld.Block.ICE;
                default -> TestWorld.Block.STONE;
            };
            int height = b == TestWorld.Block.ICE ? -1 : r.nextInt(2);
            world.set(x, height, z, b);
        }
        Harness h = new Harness(world, 0.5, 0.0, 0.5, seed, 30 + r.nextInt(150), r.nextInt(60));
        h.sim.speedAmplifier = r.nextInt(3) - 1;
        h.sim.jumpAmplifier = r.nextInt(3) - 1;
        float[] yaw = {0};
        Input[] current = {Input.idle(0)};
        h.run(1500, i -> {
            if (i % (5 + r.nextInt(20)) == 0) {
                yaw[0] += (float) (r.nextGaussian() * 60.0);
                current[0] = new Input(r.nextInt(3) - 1, r.nextInt(3) - 1, r.nextInt(3) == 0, r.nextBoolean(),
                        yaw[0]);
            }
            return new Input(current[0].forward(), current[0].strafe(), current[0].jump(), current[0].sprint(),
                    yaw[0]);
        });
        assertClean(h);
    }
}
