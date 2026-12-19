package io.github.cmdsuv.noescape.mc.core;

import io.github.cmdsuv.noescape.mc.core.geom.Box;
import io.github.cmdsuv.noescape.mc.core.geom.Vec3;

import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;

/**
 * Server-side check engine for Minecraft (Java Edition 1.21 physics). It has no dependency on Bukkit, Paper or
 * Folia: an adapter feeds it packets and world context and applies its answers (setback, cancel, alerts).
 *
 * <h2>Threading (Folia)</h2>
 * Every method may be called from any thread: netty threads for packets, the owning region thread for world
 * context, other regions for attacks. Per-player state lives in a {@link ConcurrentHashMap} and is guarded by the
 * player's own monitor. An attack reads a snapshot of the target's history under the target's monitor, releases
 * it, and only then takes the attacker's monitor, so two players attacking each other from different regions
 * cannot deadlock. The {@link ViolationSink} is invoked after every monitor is released.
 *
 * <h2>Time</h2>
 * All {@code nanos} arguments are {@link System#nanoTime()} values taken when the packet arrived from the network.
 * The engine never reads a clock itself, which keeps it deterministic and testable.
 */
public final class CheckEngine {

    private static final System.Logger LOG = System.getLogger(CheckEngine.class.getName());

    private final EngineConfig config;
    private final ViolationSink sink;
    private final ConcurrentHashMap<UUID, PlayerData> players = new ConcurrentHashMap<>();

    public CheckEngine(EngineConfig config, ViolationSink sink) {
        this.config = Objects.requireNonNull(config, "config");
        this.sink = Objects.requireNonNull(sink, "sink");
    }

    public EngineConfig config() {
        return config;
    }

    /** Starts tracking a player (login). Re-joining replaces any previous state. */
    public void join(UUID player) {
        players.put(player, new PlayerData(player, config));
    }

    /** Stops tracking a player (quit, kick). */
    public void quit(UUID player) {
        players.remove(player);
    }

    public boolean tracking(UUID player) {
        return players.containsKey(player);
    }

    public int trackedPlayers() {
        return players.size();
    }

    /**
     * A serverbound movement packet. Call it for every Pos, PosRot, Rot and StatusOnly packet, in arrival order,
     * with the world context at the reported position (or at the current position for packets without one).
     */
    public MovementResult onMovement(UUID player, MovementPacket packet, MovementContext context) {
        PlayerData d = players.get(player);
        if (d == null) {
            return MovementResult.ACCEPT;
        }
        Findings out = new Findings();
        MovementResult result;
        synchronized (d) {
            boolean awaitingTeleport = d.movement.awaitingTeleport();
            if (d.rotation.known() || packet.hasRotation()) {
                float yaw = packet.hasRotation() ? packet.yaw() : d.rotation.yaw();
                float pitch = packet.hasRotation() ? packet.pitch() : d.rotation.pitch();
                d.combat.resolve(yaw, pitch, out);
            }
            if (packet.hasRotation()) {
                boolean sample = !awaitingTeleport && !context.exemptions().contains(Exemption.SCOPING);
                d.rotation.onRotation(packet.yaw(), packet.pitch(), sample, packet.nanos(), out);
            }
            result = d.movement.onMovement(packet, context, out);
        }
        dispatch(out);
        return result;
    }

    /**
     * One client tick. Feed {@code ServerboundClientTickEndPacket} (1.21.2+); on older protocols feed every
     * movement packet instead (the client sends at most one per tick). Drives the timer check and tells the
     * movement check how many ticks passed between position packets.
     */
    public void onClientTick(UUID player, long nanos) {
        PlayerData d = players.get(player);
        if (d == null) {
            return;
        }
        Findings out = new Findings();
        synchronized (d) {
            d.timer.onClientTick(nanos, out);
            d.movement.onClientTick();
        }
        dispatch(out);
    }

    /**
     * The server teleported the player (plugin teleport, setback, ender pearl landing). Movement is ignored until
     * the client reports the target position.
     */
    public void onTeleport(UUID player, double x, double y, double z, long nanos) {
        PlayerData d = players.get(player);
        if (d == null) {
            return;
        }
        synchronized (d) {
            d.movement.onTeleport(new Vec3(x, y, z), nanos);
        }
    }

    /** Respawn or world change: like a teleport, and the client's tick clock restarts. */
    public void onWorldChange(UUID player, double x, double y, double z, long nanos) {
        PlayerData d = players.get(player);
        if (d == null) {
            return;
        }
        synchronized (d) {
            d.movement.onTeleport(new Vec3(x, y, z), nanos);
            d.timer.reset();
            d.rotation.reset();
            d.combat.reset();
            d.history.clear();
        }
    }

    /**
     * The server set the player's velocity (knockback, explosion, plugin {@code setVelocity}, fishing rod, wind
     * charge). The movement checks accept it for {@link EngineConfig#velocityWindowNanos()}.
     */
    public void onVelocity(UUID player, double vx, double vy, double vz, long nanos) {
        PlayerData d = players.get(player);
        if (d == null) {
            return;
        }
        synchronized (d) {
            d.movement.onVelocity(vx, vy, vz, nanos);
        }
    }

    /**
     * An attack packet. Returns {@link AttackResult#CANCEL} when the hit is out of reach; the look check resolves
     * with the attacker's next movement packet and only reports.
     */
    public AttackResult onAttack(UUID attacker, AttackContext attack) {
        List<Box> boxes = attack.targetBoxes();
        UUID target = attack.targetPlayer();
        if (target != null && !target.equals(attacker)) {
            PlayerData t = players.get(target);
            if (t != null) {
                long cutoff = attack.nanos() - TimeUnit.MILLISECONDS.toNanos(Math.max(0, attack.pingMillis()))
                        - config.reachHistoryMarginNanos();
                List<Box> history;
                synchronized (t) {
                    history = t.history.boxesSince(cutoff);
                }
                if (!history.isEmpty()) {
                    boxes = history;
                }
            }
        }
        PlayerData a = players.get(attacker);
        if (a == null || boxes.isEmpty()) {
            return AttackResult.ALLOW;
        }
        Findings out = new Findings();
        AttackResult result;
        synchronized (a) {
            MovementContext last = a.movement.lastContext();
            boolean unreliable = a.movement.awaitingTeleport() || (last != null
                    && (last.exemptions().contains(Exemption.VEHICLE) || last.exemptions().contains(Exemption.DEAD)));
            result = unreliable ? AttackResult.ALLOW
                    : a.combat.onAttack(attack, boxes, a.movement.attackOrigins(), a.rotation, out);
        }
        dispatch(out);
        return result;
    }

    /** A left click that was not part of digging or using an item (see {@link CheckType#CLICK_RATE}). */
    public void onClick(UUID player, long nanos) {
        PlayerData d = players.get(player);
        if (d == null) {
            return;
        }
        Findings out = new Findings();
        synchronized (d) {
            d.clicks.onClick(nanos, out);
        }
        dispatch(out);
    }

    /** Current (decayed) violation level per check; empty for untracked players. */
    public Map<CheckType, Double> violationLevels(UUID player, long nanos) {
        PlayerData d = players.get(player);
        if (d == null) {
            return Map.of();
        }
        synchronized (d) {
            return d.evidence.levels(nanos);
        }
    }

    private void dispatch(Findings out) {
        if (out.isEmpty()) {
            return;
        }
        for (Violation v : out.violations) {
            try {
                sink.onViolation(v);
            } catch (RuntimeException e) {
                LOG.log(System.Logger.Level.WARNING, "violation sink failed", e);
            }
        }
        if (out.corroboration != null) {
            try {
                sink.onCorroboration(out.corroboration);
            } catch (RuntimeException e) {
                LOG.log(System.Logger.Level.WARNING, "corroboration sink failed", e);
            }
        }
    }
}
