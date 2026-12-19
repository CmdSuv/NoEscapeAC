package io.github.cmdsuv.noescape.mc.core;

import io.github.cmdsuv.noescape.mc.core.sim.Harness;
import io.github.cmdsuv.noescape.mc.core.sim.TestWorld;
import io.github.cmdsuv.noescape.mc.core.sim.VanillaSim;
import io.github.cmdsuv.noescape.mc.core.sim.VanillaSim.Input;
import org.junit.jupiter.api.Test;

import java.util.Random;
import java.util.function.Consumer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Random play in a world full of slabs, ice, blue ice, steps, ledges and low ceilings, with random speed, jump
 * boost and slow falling effects, knockback, latency, jitter and clients with and without tick-end packets.
 */
class ClutteredWorldTest {

    private static Harness scenario(long seed, Consumer<VanillaSim> cheat, int ticks, EngineConfig config) {
        Random r = new Random(seed * 7919);
        TestWorld world = TestWorld.flat();
        for (int i = 0; i < 500; i++) {
            int x = r.nextInt(100) - 50;
            int z = r.nextInt(100) - 50;
            TestWorld.Block b = switch (r.nextInt(6)) {
                case 0 -> TestWorld.Block.SLAB;
                case 1 -> TestWorld.Block.ICE;
                case 2 -> TestWorld.Block.BLUE_ICE;
                default -> TestWorld.Block.STONE;
            };
            boolean ice = b == TestWorld.Block.ICE || b == TestWorld.Block.BLUE_ICE;
            world.set(x, ice ? -1 + r.nextInt(2) : r.nextInt(3) - 1, z, b);
            if (r.nextInt(10) == 0) {
                world.set(x, 2, z, TestWorld.Block.STONE);
            }
        }
        Harness h = new Harness(world, 0.5, 0.0, 0.5, seed, 20 + r.nextInt(250), r.nextInt(120), config,
                new Harness.Recorder(), null);
        h.sendTickEnd = r.nextBoolean();
        h.sim.speedAmplifier = r.nextInt(4) - 1;
        h.sim.jumpAmplifier = r.nextInt(4) - 1;
        h.sim.slowFalling = r.nextInt(5) == 0;
        cheat.accept(h.sim);
        float[] yaw = {0.0f};
        Input[] current = {Input.idle(0.0f)};
        h.run(ticks, i -> {
            if (r.nextInt(12) == 0) {
                yaw[0] += (float) (r.nextGaussian() * 50.0);
                current[0] = new Input(r.nextInt(3) - 1, r.nextInt(3) - 1, r.nextInt(3) == 0, r.nextBoolean(),
                        yaw[0]);
            }
            if (r.nextInt(400) == 0) {
                h.knockback(r.nextGaussian() * 0.4, 0.2 + r.nextDouble() * 0.3, r.nextGaussian() * 0.4);
            }
            Input c = current[0];
            return new Input(c.forward(), c.strafe(), c.jump(), c.sprint(), yaw[0]);
        });
        return h;
    }

    @Test
    void legitimatePlayIsNeverSetBack() {
        // No buffer: a single unexplained tick would show up as a violation.
        EngineConfig strict = EngineConfig.builder().movementBufferLimit(0).build();
        StringBuilder dirty = new StringBuilder();
        for (long seed = 1; seed <= 200; seed++) {
            Harness h = scenario(seed, sim -> { }, 2000, strict);
            if (!h.recorder.violations.isEmpty() || h.setbacks > 0) {
                dirty.append("seed ").append(seed).append(" setbacks=").append(h.setbacks).append('\n')
                        .append(h.recorder.describe());
            }
        }
        assertEquals("", dirty.toString());
    }

    private static void assertCaught(String name, Consumer<VanillaSim> cheat) {
        int caught = 0;
        for (long seed = 1; seed <= 30; seed++) {
            Harness h = scenario(seed, cheat, 600, EngineConfig.defaults());
            if (!h.recorder.violations.isEmpty()) {
                caught++;
            }
        }
        assertTrue(caught >= 29, name + " caught in only " + caught + "/30 runs");
    }

    @Test
    void cheatsAreCaughtInClutter() {
        assertCaught("speed x1.03", s -> s.cheatHorizontalScale = 1.03);
        assertCaught("high jump 0.5", s -> s.cheatJumpPower = 0.5);
        assertCaught("glide", s -> s.cheatGlideFloor = -0.1);
        assertCaught("hover", s -> s.cheatHover = true);
        assertCaught("no fall", s -> s.cheatNoFall = true);
    }
}
