package io.github.cmdsuv.noescape.mc.core.sim;

import io.github.cmdsuv.noescape.mc.core.CheckEngine;
import io.github.cmdsuv.noescape.mc.core.CheckType;
import io.github.cmdsuv.noescape.mc.core.Corroboration;
import io.github.cmdsuv.noescape.mc.core.EngineConfig;
import io.github.cmdsuv.noescape.mc.core.MovementContext;
import io.github.cmdsuv.noescape.mc.core.MovementPacket;
import io.github.cmdsuv.noescape.mc.core.MovementResult;
import io.github.cmdsuv.noescape.mc.core.Violation;
import io.github.cmdsuv.noescape.mc.core.ViolationSink;
import io.github.cmdsuv.noescape.mc.core.geom.Vec3;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Random;
import java.util.UUID;
import java.util.function.Function;
import java.util.function.UnaryOperator;

/**
 * Connects a {@link VanillaSim} client to a {@link CheckEngine} over a simulated network: one-way latency with
 * jitter, in-order delivery (TCP), setbacks travelling back to the client, and tick-end packets.
 */
public final class Harness {

    /** Collects everything the engine reports; thread safe. */
    public static final class Recorder implements ViolationSink {
        public final List<Violation> violations = Collections.synchronizedList(new ArrayList<>());
        public final List<Corroboration> corroborations = Collections.synchronizedList(new ArrayList<>());

        @Override
        public void onViolation(Violation violation) {
            violations.add(violation);
        }

        @Override
        public void onCorroboration(Corroboration corroboration) {
            corroborations.add(corroboration);
        }

        public long count(CheckType type) {
            synchronized (violations) {
                return violations.stream().filter(v -> v.check() == type).count();
            }
        }

        public String describe() {
            synchronized (violations) {
                StringBuilder sb = new StringBuilder();
                for (Violation v : violations) {
                    sb.append(v.check()).append(": ").append(v.detail()).append('\n');
                }
                return sb.toString();
            }
        }
    }

    private record Delivery(long at, Runnable action) {
    }

    public final Recorder recorder;
    public final CheckEngine engine;
    public final UUID id = UUID.randomUUID();
    public final VanillaSim sim;

    private final Random random;
    private final long latencyNanos;
    private final long jitterNanos;
    private final List<Delivery> toClient = new ArrayList<>();

    public double tickMillis = 50.0;
    public boolean sendTickEnd = true;
    public UnaryOperator<MovementContext> contextFilter = UnaryOperator.identity();
    public java.util.function.Consumer<String> debug;
    public int setbacks;
    public int ticks;

    private double clientMillis = 1_000.0;
    private long lastArrival;
    private long holdUntilNanos;

    public Harness(TestWorld world, double x, double y, double z, long seed, int latencyMillis, int jitterMillis) {
        this(world, x, y, z, seed, latencyMillis, jitterMillis, EngineConfig.defaults(), new Recorder(), null);
    }

    public Harness(TestWorld world, double x, double y, double z, long seed, int latencyMillis, int jitterMillis,
                   EngineConfig config, Recorder recorder, CheckEngine shared) {
        this.recorder = recorder;
        this.engine = shared != null ? shared : new CheckEngine(config, recorder);
        this.sim = new VanillaSim(world, x, y, z);
        this.random = new Random(seed);
        this.latencyNanos = latencyMillis * 1_000_000L;
        this.jitterNanos = jitterMillis * 1_000_000L;
        engine.join(id);
        // The login teleport: the client confirms the spawn position.
        long arrival = arrival();
        engine.onTeleport(id, x, y, z, arrival);
        deliverMovement(sim.teleport(sim.position()), arrival);
    }

    public long clientNanos() {
        return (long) (clientMillis * 1_000_000.0);
    }

    /** Server-side "now": the arrival time of the latest packet. */
    public long serverNanos() {
        return lastArrival;
    }

    /** Packets sent before {@code clientMillis + millis} are held by the network until then (a lag spike). */
    public void holdNetwork(double millis) {
        holdUntilNanos = (long) ((clientMillis + millis) * 1_000_000.0);
    }

    /** The client freezes (GC pause, alt-tab) and then runs up to ten catch-up ticks, like the vanilla timer. */
    public void freezeClient(double millis, Function<Integer, VanillaSim.Input> inputs) {
        clientMillis += millis;
        int catchUp = (int) Math.min(10, Math.floor(millis / 50.0));
        double saved = tickMillis;
        tickMillis = 0.5;
        run(catchUp, inputs);
        tickMillis = saved;
    }

    private long arrival() {
        long jitter = jitterNanos == 0 ? 0 : (long) (random.nextDouble() * jitterNanos);
        long send = clientNanos();
        long at = send + latencyNanos + jitter;
        if (send < holdUntilNanos) {
            at = Math.max(at, holdUntilNanos + latencyNanos);
        }
        at = Math.max(lastArrival, at);
        lastArrival = at;
        return at;
    }

    /** Sends an attack now (between ticks, i.e. before the next movement packet, like the vanilla client). */
    public io.github.cmdsuv.noescape.mc.core.AttackResult attack(
            java.util.function.LongFunction<io.github.cmdsuv.noescape.mc.core.AttackContext> attack) {
        return engine.onAttack(id, attack.apply(arrival()));
    }

    /** Sends a left click now. */
    public void click() {
        engine.onClick(id, arrival());
    }

    public void tick(VanillaSim.Input input) {
        long now = clientNanos();
        List<Delivery> due = new ArrayList<>();
        for (Delivery d : toClient) {
            if (d.at() <= now) {
                due.add(d);
            }
        }
        toClient.removeAll(due);
        for (Delivery d : due) {
            d.action().run();
        }
        VanillaSim.Sent sent = sim.tick(input);
        if (sent.any()) {
            deliverMovement(sent, arrival());
        }
        if (sendTickEnd) {
            engine.onClientTick(id, arrival());
        }
        clientMillis += tickMillis;
        ticks++;
    }

    public void run(int count, Function<Integer, VanillaSim.Input> inputs) {
        for (int i = 0; i < count; i++) {
            tick(inputs.apply(i));
        }
    }

    /** The server sends a velocity packet now; the client applies it when it arrives. */
    public void knockback(double vx, double vy, double vz) {
        long serverNow = lastArrival;
        engine.onVelocity(id, vx, vy, vz, serverNow);
        toClient.add(new Delivery(serverNow + latencyNanos, () -> sim.setVelocity(vx, vy, vz)));
    }

    private void deliverMovement(VanillaSim.Sent sent, long at) {
        MovementPacket packet;
        if (sent.hasPosition()) {
            packet = new MovementPacket(at, true, sent.x(), sent.y(), sent.z(), sent.hasRotation(), sent.yaw(),
                    sent.pitch(), sent.onGround());
        } else if (sent.hasRotation()) {
            packet = MovementPacket.rotation(at, sent.yaw(), sent.pitch(), sent.onGround());
        } else {
            packet = MovementPacket.status(at, sent.onGround());
        }
        MovementContext ctx = contextFilter.apply(sim.serverContext());
        MovementResult result = engine.onMovement(id, packet, ctx);
        if (debug != null) {
            debug.accept(String.format(java.util.Locale.ROOT,
                    "   srv pkt pos=%b (%.4f,%.4f,%.4f) g=%b sg=%b ceil=%b f=%.3f tp=%b -> %s",
                    packet.hasPosition(), packet.x(), packet.y(), packet.z(), packet.clientOnGround(),
                    ctx.serverOnGround(), ctx.ceilingCollision(), ctx.blockFriction(), sent.statusOnly(), result));
        }
        if (result.setback()) {
            setbacks++;
            Vec3 target = result.setbackTo();
            toClient.add(new Delivery(at + latencyNanos, () -> deliverMovement(sim.teleport(target), arrival())));
        }
    }
}
