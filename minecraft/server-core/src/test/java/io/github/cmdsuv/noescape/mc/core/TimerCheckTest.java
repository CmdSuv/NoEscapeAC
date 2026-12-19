package io.github.cmdsuv.noescape.mc.core;

import io.github.cmdsuv.noescape.mc.core.sim.Harness;
import io.github.cmdsuv.noescape.mc.core.sim.TestWorld;
import io.github.cmdsuv.noescape.mc.core.sim.VanillaSim.Input;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TimerCheckTest {

    private static Harness harness(long seed, int latency, int jitter) {
        return new Harness(TestWorld.flat(), 0.5, 0.0, 0.5, seed, latency, jitter);
    }

    private static Input walk(int i) {
        return new Input(1, 0, i % 50 == 0, true, (i / 200) * 90.0f);
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 20, 80, 150})
    void networkJitterIsNotTimer(int jitter) {
        Harness h = harness(jitter, 80, jitter);
        h.run(3000, TimerCheckTest::walk);
        assertEquals(0, h.recorder.count(CheckType.TIMER), h.recorder::describe);
    }

    @Test
    void lagSpikesAndTheirBurstsAreNotTimer() {
        Harness h = harness(2, 60, 20);
        for (int spike = 0; spike < 8; spike++) {
            h.run(300, TimerCheckTest::walk);
            h.holdNetwork(400 + spike * 400);
            h.run(100, TimerCheckTest::walk);
        }
        h.run(200, TimerCheckTest::walk);
        assertEquals(0, h.recorder.count(CheckType.TIMER), h.recorder::describe);
    }

    @Test
    void clientFreezesAndCatchUpTicksAreNotTimer() {
        Harness h = harness(3, 60, 20);
        for (int freeze = 0; freeze < 8; freeze++) {
            h.run(300, TimerCheckTest::walk);
            h.freezeClient(300 + freeze * 300, TimerCheckTest::walk);
        }
        h.run(200, TimerCheckTest::walk);
        assertEquals(0, h.recorder.count(CheckType.TIMER), h.recorder::describe);
    }

    @ParameterizedTest
    @ValueSource(doubles = {1.03, 1.1, 1.5, 2.0})
    void fasterTickRateIsTimer(double speed) {
        Harness h = harness(4, 80, 30);
        h.tickMillis = 50.0 / speed;
        h.run(2000, TimerCheckTest::walk);
        assertTrue(h.recorder.count(CheckType.TIMER) > 0, "timer x" + speed + " not flagged");
    }

    @Test
    void bankingLagDoesNotBuyLastingTimer() {
        Harness h = harness(5, 60, 10);
        h.run(200, TimerCheckTest::walk);
        h.holdNetwork(3000);
        h.run(60, TimerCheckTest::walk);
        h.tickMillis = 50.0 / 1.25;
        h.run(600, TimerCheckTest::walk);
        assertTrue(h.recorder.count(CheckType.TIMER) > 0, "timer after a banked lag spike was not flagged");
    }
}
