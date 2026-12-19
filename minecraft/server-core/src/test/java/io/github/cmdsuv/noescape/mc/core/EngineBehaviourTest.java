package io.github.cmdsuv.noescape.mc.core;

import io.github.cmdsuv.noescape.mc.core.geom.Vec3;
import io.github.cmdsuv.noescape.mc.core.sim.Harness;
import io.github.cmdsuv.noescape.mc.core.sim.TestWorld;
import io.github.cmdsuv.noescape.mc.core.sim.VanillaSim.Input;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EngineBehaviourTest {

    private static final MovementContext GROUND = MovementContext.builder().serverOnGround(true).build();

    @Test
    void untrackedPlayersAreIgnored() {
        CheckEngine engine = new CheckEngine(EngineConfig.defaults(), ViolationSink.NONE);
        UUID id = UUID.randomUUID();
        assertEquals(MovementResult.ACCEPT,
                engine.onMovement(id, MovementPacket.position(1, 100, 100, 100, true), GROUND));
        assertEquals(AttackResult.ALLOW, engine.onAttack(id, AttackContext.player(1, UUID.randomUUID(), 50)));
        engine.onClientTick(id, 1);
        engine.onClick(id, 1);
        assertTrue(engine.violationLevels(id, 1).isEmpty());
        engine.join(id);
        assertTrue(engine.tracking(id));
        engine.quit(id);
        assertFalse(engine.tracking(id));
    }

    @Test
    void movementBeforeATeleportIsConfirmedIsIgnored() {
        Harness.Recorder recorder = new Harness.Recorder();
        CheckEngine engine = new CheckEngine(EngineConfig.defaults(), recorder);
        UUID id = UUID.randomUUID();
        engine.join(id);
        long t = 1_000_000_000L;
        engine.onMovement(id, MovementPacket.position(t, 0.5, 0, 0.5, true), GROUND);
        engine.onTeleport(id, 500.5, 0, 500.5, t);
        // In-flight packets from before the teleport, then a wild one: none of them count.
        for (int i = 1; i <= 5; i++) {
            assertEquals(MovementResult.ACCEPT,
                    engine.onMovement(id, MovementPacket.position(t + i * 50_000_000L, 0.5, 0, 0.5 + i * 5, true),
                            GROUND));
        }
        assertEquals(MovementResult.ACCEPT,
                engine.onMovement(id, MovementPacket.position(t + 400_000_000L, 500.5, 0, 500.5, false), GROUND));
        // After the confirmation the checks continue from the teleport target.
        MovementResult jumpAway = engine.onMovement(id,
                MovementPacket.position(t + 450_000_000L, 500.5, 0, 510.5, true), GROUND);
        assertTrue(recorder.count(CheckType.SPEED) > 0, recorder::describe);
        assertTrue(jumpAway.setback());
        assertEquals(new Vec3(500.5, 0, 500.5), jumpAway.setbackTo());
    }

    @Test
    void anUnconfirmedTeleportTimesOut() {
        Harness.Recorder recorder = new Harness.Recorder();
        CheckEngine engine = new CheckEngine(EngineConfig.builder().teleportTimeoutMillis(1000).build(), recorder);
        UUID id = UUID.randomUUID();
        engine.join(id);
        long t = 1_000_000_000L;
        engine.onMovement(id, MovementPacket.position(t, 0.5, 0, 0.5, true), GROUND);
        engine.onTeleport(id, 99.5, 0, 99.5, t);
        engine.onMovement(id, MovementPacket.position(t + 2_000_000_000L, 0.5, 0, 0.6, true), GROUND);
        engine.onMovement(id, MovementPacket.position(t + 2_050_000_000L, 0.5, 0, 0.7, true), GROUND);
        assertTrue(recorder.violations.isEmpty(), recorder::describe);
    }

    @Test
    void sinkExceptionsDoNotEscape() {
        CheckEngine engine = new CheckEngine(EngineConfig.defaults(), v -> {
            throw new IllegalStateException("broken sink");
        });
        UUID id = UUID.randomUUID();
        engine.join(id);
        long t = 1_000_000_000L;
        for (int i = 0; i < 100; i++) {
            engine.onClick(id, t + i * 20_000_000L);
        }
        assertTrue(engine.violationLevels(id, t + 2_000_000_000L).containsKey(CheckType.CLICK_RATE));
    }

    @Test
    void violationLevelsDecay() {
        Harness.Recorder recorder = new Harness.Recorder();
        CheckEngine engine = new CheckEngine(EngineConfig.builder().vlDecayPerSecond(1.0).build(), recorder);
        UUID id = UUID.randomUUID();
        engine.join(id);
        long t = 1_000_000_000L;
        for (int i = 0; i < 100; i++) {
            engine.onClick(id, t + i * 20_000_000L);
        }
        double vl = engine.violationLevels(id, t + 2_000_000_000L).get(CheckType.CLICK_RATE);
        assertTrue(vl > 0);
        assertTrue(engine.violationLevels(id, t + 2_000_000_000L + (long) (vl * 2e9)).isEmpty());
    }

    /** Clients without tick-end packets (older protocols): the adapter feeds movement packets as ticks. */
    @ParameterizedTest
    @ValueSource(longs = {11, 22, 33})
    void legacyClientsWithoutTickEndPackets(long seed) {
        Random r = new Random(seed);
        TestWorld world = TestWorld.flat();
        for (int i = 0; i < 200; i++) {
            world.set(r.nextInt(60) - 30, r.nextInt(2), r.nextInt(60) - 30, TestWorld.Block.STONE);
        }
        Harness h = new Harness(world, 0.5, 0.0, 0.5, seed, 80, 40);
        h.sendTickEnd = false;
        float[] yaw = {0};
        h.run(1500, i -> {
            if (i % 17 == 0) {
                yaw[0] += (float) (r.nextGaussian() * 70);
            }
            return new Input(r.nextInt(8) == 0 ? 0 : 1, (i / 31) % 3 - 1, (i / 7) % 3 == 0, i % 90 < 60, yaw[0]);
        });
        assertTrue(h.recorder.violations.isEmpty(), h.recorder::describe);
        assertEquals(0, h.setbacks);
    }

    /**
     * Folia: players live on different region threads and attack each other across regions. Every pair attacks
     * both ways at once; the engine must neither deadlock nor corrupt state.
     */
    @Test
    @Timeout(value = 60, unit = TimeUnit.SECONDS)
    void concurrentPlayersAcrossRegions() throws Exception {
        Harness.Recorder recorder = new Harness.Recorder();
        CheckEngine engine = new CheckEngine(EngineConfig.defaults(), recorder);
        int players = 16;
        List<UUID> ids = new ArrayList<>();
        for (int i = 0; i < players; i++) {
            UUID id = UUID.randomUUID();
            ids.add(id);
            engine.join(id);
        }
        ExecutorService pool = Executors.newFixedThreadPool(8);
        CountDownLatch start = new CountDownLatch(1);
        AtomicInteger attacks = new AtomicInteger();
        List<Future<?>> futures = new ArrayList<>();
        for (int p = 0; p < players; p++) {
            final int me = p;
            futures.add(pool.submit(() -> {
                start.await();
                Random r = new Random(me);
                UUID id = ids.get(me);
                double x = me * 1.5;
                long t = 1_000_000_000L;
                for (int tick = 0; tick < 3000; tick++) {
                    t += 50_000_000L;
                    x += 0.1;
                    engine.onMovement(id, MovementPacket.positionRotation(t, x, 0, 0, 0, 0, true), GROUND);
                    engine.onClientTick(id, t);
                    UUID other = ids.get(r.nextInt(players));
                    engine.onAttack(id, AttackContext.player(t, other, 50));
                    attacks.incrementAndGet();
                    if (tick % 100 == 0) {
                        engine.violationLevels(id, t);
                    }
                }
                return null;
            }));
        }
        start.countDown();
        for (Future<?> f : futures) {
            f.get(50, TimeUnit.SECONDS);
        }
        pool.shutdown();
        assertEquals(players * 3000, attacks.get());
        assertEquals(players, engine.trackedPlayers());
        assertEquals(0, recorder.count(CheckType.SPEED) + recorder.count(CheckType.VERTICAL), recorder::describe);
    }
}
