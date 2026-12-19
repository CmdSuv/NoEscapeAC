package io.github.cmdsuv.noescape.mc.core;

import io.github.cmdsuv.noescape.mc.core.geom.Box;
import io.github.cmdsuv.noescape.mc.core.geom.Vec3;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;

/**
 * Speed, vertical and ground-spoof checks for one player.
 *
 * <p>Instead of re-simulating the client (which needs the exact input and the full world), the check bounds what
 * vanilla physics allows between two position packets. The horizontal bound is the previous displacement times
 * the friction of the previous tick plus the largest acceleration of this tick. The vertical check accepts a
 * displacement only if one vanilla candidate explains it: momentum under gravity, a jump, a step-up, a landing or
 * ceiling clamp, server velocity, or the client's unloaded-chunk fall after a teleport.
 *
 * <p>Tick model: a tick starts from the state at the previous position (ground flag, block friction), applies
 * acceleration, moves, and then applies the friction chosen at the start of the tick. The server ground flag at
 * a position is therefore used for the tick that leaves that position.
 */
final class MovementCheck {

    private static final double TELEPORT_MATCH = 1.0e-3;
    private static final int TELEPORT_VERTICAL_GRACE = 10;

    private record PendingTeleport(Vec3 target, long nanos) {
    }

    private record PendingVelocity(double x, double y, double z, long expires) {
    }

    private record TimedContext(long nanos, MovementContext context) {
    }

    private final EngineConfig config;
    private final Evidence evidence;
    private final PositionHistory history;

    private Vec3 position;
    private Vec3 previousPosition;
    private Vec3 lastSafe;
    private double lastDx;
    private double lastDy;
    private double lastDz;
    private boolean groundBefore;
    private double frictionBefore = MovementContext.DEFAULT_FRICTION;
    private double frictionFactor = 1.0;
    private final List<Double> postVy = new ArrayList<>(List.of(0.0));
    private MovementContext lastContext;
    private int grace;
    private int verticalGrace;
    private int ticksSincePosition;
    private boolean lastClaim;

    private final ArrayDeque<PendingTeleport> teleports = new ArrayDeque<>();
    private final List<PendingVelocity> velocities = new ArrayList<>();
    private final ArrayDeque<TimedContext> recent = new ArrayDeque<>();

    private final Buffer speedBuffer = new Buffer();
    private final Buffer verticalBuffer = new Buffer();
    private final Buffer groundBuffer = new Buffer();

    /* Scratch state of the vertical evaluation. */
    private final List<Double> nextPostVy = new ArrayList<>();

    MovementCheck(EngineConfig config, Evidence evidence, PositionHistory history) {
        this.config = config;
        this.evidence = evidence;
        this.history = history;
    }

    /* ------------------------------------------------------------------ inputs from other events */

    void onClientTick() {
        if (ticksSincePosition < Integer.MAX_VALUE) {
            ticksSincePosition++;
        }
    }

    void onTeleport(Vec3 target, long nanos) {
        PendingTeleport last = teleports.peekLast();
        if (last != null && closeTo(last.target(), target)) {
            return;
        }
        teleports.addLast(new PendingTeleport(target, nanos));
    }

    void onVelocity(double x, double y, double z, long nanos) {
        velocities.add(new PendingVelocity(x, y, z, nanos + config.velocityWindowNanos()));
    }

    boolean awaitingTeleport() {
        return !teleports.isEmpty();
    }

    /** Eye anchors for an attack: the last accepted position and the one before it (feet positions). */
    List<Vec3> attackOrigins() {
        List<Vec3> out = new ArrayList<>(2);
        if (position != null) {
            out.add(position);
        }
        if (previousPosition != null) {
            out.add(previousPosition);
        }
        return out;
    }

    MovementContext lastContext() {
        return lastContext;
    }

    /* ------------------------------------------------------------------ movement packets */

    MovementResult onMovement(MovementPacket packet, MovementContext ctx, Findings out) {
        long now = packet.nanos();
        expire(now);
        remember(now, ctx);

        if (!packet.hasPosition()) {
            checkStatusGround(packet, ctx, out);
            lastClaim = packet.clientOnGround();
            if (position != null) {
                groundBefore = (groundBefore || ctx.serverOnGround()) && packet.clientOnGround();
            }
            return MovementResult.ACCEPT;
        }

        Vec3 pos = new Vec3(packet.x(), packet.y(), packet.z());
        if (teleports.isEmpty()) {
            lastClaim = packet.clientOnGround();
        }
        int ticks = ticksSincePosition;
        ticksSincePosition = 0;

        if (!teleports.isEmpty()) {
            return handleTeleportWait(pos, ctx, packet.clientOnGround(), now);
        }
        if (position == null) {
            rebase(pos, ctx, now, config.graceTicks(), true);
            return MovementResult.ACCEPT;
        }

        double dx = pos.x() - position.x();
        double dy = pos.y() - position.y();
        double dz = pos.z() - position.z();

        boolean exempt = ctx.exempt() || (lastContext != null && lastContext.exempt());
        if (exempt) {
            advance(pos, dx, dy, dz, ctx, packet.clientOnGround(), now, false);
            setPostVy(dy, 0.0);
            grace = config.graceTicks();
            speedBuffer.pass(config.movementBufferDecay());
            verticalBuffer.pass(config.movementBufferDecay());
            groundBuffer.pass(config.movementBufferDecay());
            if (ctx.serverOnGround()) {
                lastSafe = pos;
            }
            return MovementResult.ACCEPT;
        }

        boolean skipped = ticks >= 2;
        boolean inGrace = grace > 0;

        double horizontal = Math.hypot(dx, dz);
        // A jump adds the sprint boost. Under a low ceiling vanilla may pick a zero step height that cancels the
        // jump's rise but keeps the boost; the client then reports leaving the ground without moving up.
        boolean mayJump = groundBefore || skipped || inGrace;
        boolean jumped = mayJump && (dy > 1.0e-4
                || (!packet.clientOnGround() && (ctx.lowCeiling() || lastContext.lowCeiling())));
        double horizontalLimit = horizontalLimit(ctx, jumped, skipped, inGrace);
        double horizontalOffense = horizontal - horizontalLimit;

        double verticalOffense = verticalOffense(ctx, dy, skipped, inGrace);

        boolean groundSpoof = !inGrace && !skipped && packet.clientOnGround() && !ctx.serverOnGround();

        // A failure sets the player back once it is large enough to be an advantage; it only becomes a
        // violation when it repeats (buffer) or is blatant.
        boolean setback = false;
        if (horizontalOffense > 0.0) {
            setback |= horizontalOffense > config.setbackHorizontalOffense();
            if (speedBuffer.fail(1.0, config.movementBufferLimit())
                    || horizontalOffense > config.immediateHorizontalOffense()) {
                evidence.flag(CheckType.SPEED, String.format(Locale.ROOT,
                        "moved %.4f, vanilla allows %.4f (+%.4f)", horizontal, horizontalLimit, horizontalOffense),
                        now, out);
                setback = true;
            }
        } else {
            speedBuffer.pass(config.movementBufferDecay());
        }

        if (verticalOffense > 0.0) {
            setback |= verticalOffense > config.setbackVerticalOffense();
            if (verticalBuffer.fail(1.0, config.movementBufferLimit())
                    || verticalOffense > config.immediateVerticalOffense()) {
                evidence.flag(CheckType.VERTICAL, String.format(Locale.ROOT,
                        "dy %.5f matches no vanilla motion (off by %.5f)", dy, verticalOffense), now, out);
                setback = true;
            }
        } else {
            verticalBuffer.pass(config.movementBufferDecay());
        }

        if (groundSpoof) {
            if (groundBuffer.fail(1.0, config.movementBufferLimit())) {
                evidence.flag(CheckType.GROUND_SPOOF, "client claims ground, server finds none", now, out);
                setback = true;
            }
        } else {
            groundBuffer.pass(config.movementBufferDecay());
        }

        if (setback && lastSafe != null) {
            onTeleport(lastSafe, now);
            return MovementResult.setbackTo(lastSafe);
        }

        boolean clean = horizontalOffense <= 0.0 && verticalOffense <= 0.0 && !groundSpoof;
        advance(pos, dx, dy, dz, ctx, packet.clientOnGround(), now, skipped);
        if (clean && ((!inGrace && verticalGrace == 0 && !skipped) || ctx.serverOnGround())) {
            lastSafe = pos;
        }
        return MovementResult.ACCEPT;
    }

    private MovementResult handleTeleportWait(Vec3 pos, MovementContext ctx, boolean claim, long now) {
        PendingTeleport first = teleports.peekFirst();
        if (closeTo(pos, first.target())) {
            teleports.pollFirst();
            if (teleports.isEmpty()) {
                rebase(pos, ctx, now, 0, true);
                // The confirmation always claims "not on ground", but a teleport does not touch the client's
                // ground flag: its next tick may still jump if it stood on ground before the teleport.
                groundBefore = ctx.serverOnGround() || lastClaim;
                verticalGrace = TELEPORT_VERTICAL_GRACE;
            }
            return MovementResult.ACCEPT;
        }
        lastClaim = claim;
        if (now - first.nanos() > config.teleportTimeoutNanos()) {
            // The client never confirmed. The server stays authoritative over where the player is; rebase so the
            // checks do not keep comparing against a position the player never reached.
            teleports.clear();
            rebase(pos, ctx, now, config.graceTicks(), false);
        }
        // Vanilla ignores movement until the client confirms the teleport.
        return MovementResult.ACCEPT;
    }

    private void checkStatusGround(MovementPacket packet, MovementContext ctx, Findings out) {
        boolean exempt = ctx.exempt() || (lastContext != null && lastContext.exempt());
        if (position == null || !teleports.isEmpty() || grace > 0 || exempt) {
            return;
        }
        if (packet.clientOnGround() && !ctx.serverOnGround()) {
            if (groundBuffer.fail(1.0, config.movementBufferLimit())) {
                evidence.flag(CheckType.GROUND_SPOOF, "client claims ground without moving, server finds none",
                        packet.nanos(), out);
            }
        }
    }

    /* ------------------------------------------------------------------ horizontal */

    private double horizontalLimit(MovementContext ctx, boolean jumped, boolean skipped, boolean inGrace) {
        double factor = skipped || inGrace ? 1.0 : frictionFactor;
        double start = Math.hypot(lastDx, lastDz) * factor;
        if (skipped) {
            start = Math.max(start, config.smallMoveThreshold());
        }
        double speed = recentMaxEffectiveSpeed();
        double acceleration;
        if (groundBefore || skipped || inGrace) {
            acceleration = Math.max(Physics.groundAcceleration(speed, frictionBefore),
                    Physics.groundAcceleration(speed, MovementContext.DEFAULT_FRICTION));
        } else {
            acceleration = Physics.AIR_ACCELERATION_SPRINT;
        }
        double boost = jumped ? Physics.SPRINT_JUMP_BOOST : 0.0;
        double knockback = 0.0;
        for (PendingVelocity v : velocities) {
            knockback = Math.max(knockback, Math.hypot(v.x(), v.z()));
        }
        int pushers = Math.max(ctx.collidingEntities(), lastContext == null ? 0 : lastContext.collidingEntities());
        double push = Physics.ENTITY_PUSH * pushers;
        double slack = skipped ? config.smallMoveThreshold() : 0.0;
        return start + acceleration + boost + knockback + push + slack + config.horizontalTolerance();
    }

    /* ------------------------------------------------------------------ vertical */

    /** Returns how far {@code dy} is from the closest vanilla explanation (0 or less when explained). */
    private double verticalOffense(MovementContext ctx, double dy, boolean skipped, boolean inGrace) {
        if (inGrace) {
            setPostVy(dy, 0.0);
            return 0.0;
        }
        double tol = config.verticalTolerance();
        List<Double> momentum = momentumCandidates();
        List<Double> jumps = recentJumpVelocities();
        double step = recentMaxStepHeight();
        boolean canJump = groundBefore || skipped;

        if (skipped) {
            // Ticks without a position packet moved less than the send threshold, so only an upper bound holds.
            double up = canJump ? Math.max(step, max(jumps)) : Double.NEGATIVE_INFINITY;
            up = Math.max(up, max(momentum));
            for (PendingVelocity v : velocities) {
                up = Math.max(up, v.y());
            }
            setPostVy(dy, 0.0);
            return dy - (up + config.smallMoveThreshold() + tol);
        }

        nextPostVy.clear();
        double best = Double.POSITIVE_INFINITY;
        boolean explainedWithoutVelocity = false;
        PendingVelocity velocityMatch = null;

        List<Double> plain = new ArrayList<>(momentum);
        if (canJump) {
            for (double j : jumps) {
                for (double m : momentum) {
                    plain.add(Math.max(j, m));
                }
            }
        }
        if (verticalGrace > 0) {
            plain.add(0.0);
            plain.add(Physics.UNLOADED_CHUNK_FALL);
        }
        for (double v : plain) {
            double off = explain(v, dy, ctx, tol);
            best = Math.min(best, off);
            explainedWithoutVelocity |= off <= 0.0;
        }
        // Step-up, never higher than the step height: from ground (including a jump that also stepped, which
        // can end above air), or in the tick that lands on ground (vanilla steps whenever the vertical move was
        // stopped from below). The landing case must end on ground, or falling players could climb the air.
        boolean falling = false;
        for (double m : momentum) {
            falling |= m < 0.0;
        }
        if ((canJump || (falling && ctx.serverOnGround())) && dy > 0.0) {
            double off = dy - (step + tol);
            if (off <= 0.0) {
                nextPostVy.add(0.0);
                explainedWithoutVelocity = true;
            }
            best = Math.min(best, Math.max(off, 0.0));
        }

        for (PendingVelocity pv : velocities) {
            List<Double> starts = new ArrayList<>();
            starts.add(pv.y());
            for (double m : momentum) {
                starts.add(m + pv.y());
            }
            if (canJump) {
                for (double j : jumps) {
                    starts.add(Math.max(j, pv.y()));
                }
            }
            for (double v : starts) {
                double off = explain(v, dy, ctx, tol);
                if (off <= 0.0 && velocityMatch == null) {
                    velocityMatch = pv;
                }
                best = Math.min(best, off);
            }
        }

        if (best > 0.0) {
            // Unexplained: continue from the observed motion so one odd tick does not cascade into the next.
            boolean clamped = ctx.serverOnGround() || ctx.ceilingCollision();
            setPostVy(dy, clamped ? 0.0 : dy);
            return best;
        }
        if (!explainedWithoutVelocity && velocityMatch != null) {
            velocities.remove(velocityMatch);
        }
        postVy.clear();
        for (double p : nextPostVy) {
            addDistinct(postVy, p);
        }
        if (postVy.isEmpty()) {
            postVy.add(dy);
        }
        return best;
    }

    /**
     * Distance between {@code dy} and the displacement a tick starting with vertical velocity {@code v} can produce
     * (free move, landing clamp or ceiling clamp). Records the post-move velocities of every match.
     */
    private double explain(double v, double dy, MovementContext ctx, double tol) {
        double best = Math.abs(dy - v) - tol;
        if (best <= 0.0) {
            nextPostVy.add(dy);
            if ((ctx.serverOnGround() && dy <= tol) || (ctx.ceilingCollision() && dy >= -tol)) {
                nextPostVy.add(0.0);
            }
        }
        if (ctx.serverOnGround() && v < 0.0) {
            double off = distanceToInterval(dy, v - tol, tol);
            if (off <= 0.0) {
                nextPostVy.add(0.0);
            }
            best = Math.min(best, off);
        }
        if (ctx.ceilingCollision() && v > 0.0) {
            double off = distanceToInterval(dy, -tol, v + tol);
            if (off <= 0.0) {
                nextPostVy.add(0.0);
            }
            best = Math.min(best, off);
        }
        return best;
    }

    private static double distanceToInterval(double x, double lo, double hi) {
        if (x < lo) {
            return lo - x;
        }
        if (x > hi) {
            return x - hi;
        }
        return 0.0;
    }

    /** Start velocities of this tick that follow from the previous tick under gravity (with zeroing variants). */
    private List<Double> momentumCandidates() {
        List<Double> out = new ArrayList<>();
        boolean anySlow = false;
        boolean anyNormal = false;
        List<Double> gravities = new ArrayList<>();
        for (TimedContext t : recent) {
            anySlow |= t.context().slowFalling();
            anyNormal |= !t.context().slowFalling();
            addDistinct(gravities, t.context().gravity());
        }
        if (gravities.isEmpty()) {
            gravities.add(MovementContext.DEFAULT_GRAVITY);
            anyNormal = true;
        }
        for (double post : postVy) {
            for (double g : gravities) {
                if (anySlow) {
                    addWithZeroing(out, Physics.nextVerticalVelocity(post, g, true));
                }
                if (anyNormal) {
                    addWithZeroing(out, Physics.nextVerticalVelocity(post, g, false));
                }
            }
        }
        return out;
    }

    private static void addWithZeroing(List<Double> out, double v) {
        addDistinct(out, v);
        for (double threshold : Physics.ZERO_THRESHOLDS) {
            if (Math.abs(v) < threshold) {
                addDistinct(out, 0.0);
            }
        }
    }

    private static void addDistinct(List<Double> list, double v) {
        for (double existing : list) {
            if (Math.abs(existing - v) < 1.0e-9) {
                return;
            }
        }
        list.add(v);
    }

    private static double max(List<Double> values) {
        double m = Double.NEGATIVE_INFINITY;
        for (double v : values) {
            m = Math.max(m, v);
        }
        return m;
    }

    /* ------------------------------------------------------------------ attribute envelope */

    private void remember(long now, MovementContext ctx) {
        recent.addLast(new TimedContext(now, ctx));
        while (recent.size() > 1 && now - recent.peekFirst().nanos() > config.attributeWindowNanos()) {
            recent.pollFirst();
        }
    }

    private double recentMaxEffectiveSpeed() {
        double speed = 0.0;
        for (TimedContext t : recent) {
            MovementContext c = t.context();
            double s = c.sprinting() ? c.movementSpeed() : c.movementSpeed() * Physics.SPRINT_MULTIPLIER;
            speed = Math.max(speed, s);
        }
        return speed;
    }

    private List<Double> recentJumpVelocities() {
        List<Double> out = new ArrayList<>();
        for (TimedContext t : recent) {
            addDistinct(out, t.context().jumpVelocity());
        }
        return out;
    }

    private double recentMaxStepHeight() {
        double step = 0.0;
        for (TimedContext t : recent) {
            step = Math.max(step, t.context().stepHeight());
        }
        return step;
    }

    private void expire(long now) {
        Iterator<PendingVelocity> it = velocities.iterator();
        while (it.hasNext()) {
            if (now > it.next().expires()) {
                it.remove();
            }
        }
    }

    /* ------------------------------------------------------------------ state transitions */

    private void advance(Vec3 pos, double dx, double dy, double dz, MovementContext ctx, boolean clientGround,
                         long now, boolean skipped) {
        frictionFactor = skipped ? 1.0
                : (groundBefore ? Physics.groundFrictionFactor(frictionBefore) : Physics.AIR_FRICTION);
        lastDx = dx;
        lastDy = dy;
        lastDz = dz;
        previousPosition = position;
        position = pos;
        // The client's physics follow its own ground flag. Trust a ground claim only where the server finds
        // ground too (a false claim is the ground-spoof check's business); a claim of air is always honoured: it
        // happens legitimately after a jump that also stepped up, and claiming air on ground gains nothing.
        groundBefore = ctx.serverOnGround() && clientGround;
        frictionBefore = ctx.blockFriction();
        lastContext = ctx;
        if (grace > 0) {
            grace--;
        }
        if (verticalGrace > 0) {
            verticalGrace--;
        }
        history.record(now, Box.ofEntity(pos.x(), pos.y(), pos.z(), ctx.width(), ctx.height()));
    }

    private void rebase(Vec3 pos, MovementContext ctx, long now, int graceTicks, boolean safe) {
        previousPosition = null;
        position = pos;
        if (safe || lastSafe == null) {
            lastSafe = pos;
        }
        lastDx = 0.0;
        lastDy = 0.0;
        lastDz = 0.0;
        groundBefore = ctx.serverOnGround();
        frictionBefore = ctx.blockFriction();
        frictionFactor = 1.0;
        lastContext = ctx;
        setPostVy(0.0, 0.0);
        grace = Math.max(grace, graceTicks);
        history.record(now, Box.ofEntity(pos.x(), pos.y(), pos.z(), ctx.width(), ctx.height()));
    }

    private void setPostVy(double a, double b) {
        postVy.clear();
        postVy.add(a);
        addDistinct(postVy, b);
    }

    private static boolean closeTo(Vec3 a, Vec3 b) {
        return Math.abs(a.x() - b.x()) <= TELEPORT_MATCH && Math.abs(a.y() - b.y()) <= TELEPORT_MATCH
                && Math.abs(a.z() - b.z()) <= TELEPORT_MATCH;
    }
}
