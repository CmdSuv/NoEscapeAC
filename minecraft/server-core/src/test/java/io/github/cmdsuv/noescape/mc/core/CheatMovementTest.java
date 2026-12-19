package io.github.cmdsuv.noescape.mc.core;

import io.github.cmdsuv.noescape.mc.core.sim.Harness;
import io.github.cmdsuv.noescape.mc.core.sim.TestWorld;
import io.github.cmdsuv.noescape.mc.core.sim.VanillaSim.Input;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Each cheat changes one thing in an otherwise vanilla client; the matching check must flag and set back. */
class CheatMovementTest {

    private static Harness flat(long seed) {
        return new Harness(TestWorld.flat(), 0.5, 0.0, 0.5, seed, 60, 20);
    }

    private static void assertFlagged(Harness h, CheckType type) {
        assertTrue(h.recorder.count(type) > 0, () -> type + " not flagged; got:\n" + h.recorder.describe());
        assertTrue(h.setbacks > 0, "the cheat was never set back");
    }

    @ParameterizedTest
    @ValueSource(doubles = {1.05, 1.1, 1.3})
    void speedHackOnGround(double scale) {
        Harness h = flat(1);
        h.sim.cheatHorizontalScale = scale;
        h.run(200, i -> new Input(1, 0, false, true, 0));
        assertFlagged(h, CheckType.SPEED);
    }

    @Test
    void speedHackWhileBunnyHopping() {
        Harness h = flat(2);
        h.sim.cheatHorizontalScale = 1.08;
        h.run(300, i -> new Input(1, 0, true, true, 0));
        assertFlagged(h, CheckType.SPEED);
    }

    @Test
    void speedHackIsHeldBackBySetbacks() {
        Harness legit = flat(3);
        legit.run(400, i -> new Input(1, 0, false, true, 0));
        Harness cheat = flat(3);
        cheat.sim.cheatHorizontalScale = 1.3;
        cheat.run(400, i -> new Input(1, 0, false, true, 0));
        assertTrue(cheat.sim.z <= legit.sim.z + 2.0,
                "setbacks should keep the cheater from outrunning a legit player: " + cheat.sim.z + " vs "
                        + legit.sim.z);
    }

    @Test
    void hoverFlight() {
        Harness h = flat(4);
        h.sim.cheatHover = true;
        h.run(100, i -> new Input(1, 0, i == 5, true, 0));
        assertFlagged(h, CheckType.VERTICAL);
    }

    @Test
    void glide() {
        TestWorld world = TestWorld.flat().fill(0, 0, 0, 0, 39, 0, TestWorld.Block.STONE);
        Harness h = new Harness(world, 0.5, 40.0, 0.5, 5, 60, 20);
        h.sim.cheatGlideFloor = -0.05;
        h.run(5, i -> new Input(1, 0, false, true, 0));
        h.run(100, i -> Input.idle(0));
        assertFlagged(h, CheckType.VERTICAL);
    }

    @Test
    void highJump() {
        Harness h = flat(6);
        h.sim.cheatJumpPower = 0.6;
        h.run(200, i -> new Input(0, 0, true, false, 0));
        assertFlagged(h, CheckType.VERTICAL);
    }

    @Test
    void slightHighJumpIsStillCaught() {
        Harness h = flat(7);
        h.sim.cheatJumpPower = 0.45;
        h.run(200, i -> new Input(0, 0, true, false, 0));
        assertFlagged(h, CheckType.VERTICAL);
    }

    @Test
    void stepHack() {
        TestWorld world = TestWorld.flat();
        for (int z = 3; z < 150; z += 3) {
            world.fill(-3, 0, z, 3, 0, z, TestWorld.Block.STONE);
        }
        Harness h = new Harness(world, 0.5, 0.0, 0.5, 8, 60, 20);
        h.sim.stepHeight = 1.0;
        h.run(300, i -> new Input(1, 0, false, true, 0));
        assertFlagged(h, CheckType.VERTICAL);
    }

    @Test
    void noFallGroundSpoof() {
        TestWorld world = TestWorld.flat().fill(0, 0, 0, 0, 29, 0, TestWorld.Block.STONE);
        Harness h = new Harness(world, 0.5, 30.0, 0.5, 9, 60, 20);
        h.sim.cheatNoFall = true;
        h.run(5, i -> new Input(1, 0, false, true, 0));
        h.run(60, i -> Input.idle(0));
        assertFlagged(h, CheckType.GROUND_SPOOF);
    }

    @Test
    void airJumpingIsNotAJump() {
        Harness h = flat(10);
        h.sim.cheatNoFall = true;
        h.run(20, i -> Input.idle(0));
        // A client that jumps again in the air (claiming ground each time) is a fly hack.
        h.run(120, i -> {
            if (i % 6 == 0) {
                h.sim.onGround = true;
            }
            return new Input(1, 0, true, true, 0);
        });
        assertTrue(h.recorder.count(CheckType.VERTICAL) + h.recorder.count(CheckType.GROUND_SPOOF) > 0,
                h.recorder::describe);
    }

    @Test
    void stepFlyCannotClimbTheAir() {
        Harness h = flat(12);
        h.run(20, i -> Input.idle(0));
        h.sim.cheatAirStep = 0.6;
        double highest = 0.0;
        for (int i = 0; i < 100; i++) {
            h.tick(new Input(1, 0, false, true, 0));
            highest = Math.max(highest, h.sim.y);
        }
        assertFlagged(h, CheckType.GROUND_SPOOF);
        // Setbacks arrive after the round trip; the climb between two of them stays small.
        assertTrue(highest < 6.0, "climbed to " + highest);
    }

    @Test
    void fakeStepThenJumpIsNoFenceJump() {
        // Stepping up 0.6 onto nothing and then jumping would clear a 1.5 block fence; vanilla never can.
        Harness h = flat(13);
        h.run(20, i -> Input.idle(0));
        for (int attempt = 0; attempt < 10; attempt++) {
            h.sim.cheatFakeStepOnce = true;
            h.tick(new Input(1, 0, false, true, 0));
            h.run(30, i -> new Input(1, 0, i == 0, true, 0));
        }
        assertTrue(h.recorder.count(CheckType.VERTICAL) + h.recorder.count(CheckType.GROUND_SPOOF) > 0,
                h.recorder::describe);
        assertTrue(h.setbacks >= 10, "every fake step must be set back, got " + h.setbacks);
    }

    @Test
    void cheatsCorroborate() {
        Harness h = flat(11);
        h.sim.cheatHorizontalScale = 1.3;
        h.run(100, i -> new Input(1, 0, false, true, 0));
        assertTrue(h.recorder.corroborations.isEmpty(), "one check alone must not corroborate");
        h.sim.cheatHorizontalScale = 1.0;
        h.run(40, i -> Input.idle(0));
        h.sim.cheatHover = true;
        h.run(100, i -> new Input(1, 0, i % 30 == 0, true, 0));
        assertTrue(h.recorder.count(CheckType.VERTICAL) > 0, h.recorder::describe);
        assertTrue(h.recorder.corroborations.size() > 0, h.recorder::describe);
        Corroboration c = h.recorder.corroborations.get(0);
        assertTrue(c.checks().size() >= 2);
        assertEquals(h.id, c.player());
    }
}
