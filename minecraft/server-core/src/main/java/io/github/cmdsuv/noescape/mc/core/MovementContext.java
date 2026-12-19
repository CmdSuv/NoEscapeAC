package io.github.cmdsuv.noescape.mc.core;

import java.util.Collections;
import java.util.EnumSet;
import java.util.Set;

/**
 * Server-side world and attribute state at the position a movement packet reports. The adapter computes it on
 * the thread that owns the player (the player's region thread on Folia). The defaults describe a survival player
 * without effects standing on a full stone block.
 *
 * <p>The block queries below use the <em>swept box</em>: the smallest box that contains the player's box at the
 * reported position and at the previous horizontal position, both at the reported height. Vanilla resolves the
 * vertical collision before the horizontal ones and may then step up onto a shape it only touched on the way, so
 * a legitimate client can be on ground (or under a ceiling) anywhere along its path in that tick, including after
 * walking off an edge or stepping up and sliding past the stepped-on block.
 *
 * @param serverOnGround    the swept box, moved down by 0.001, collides with a block (or a boat/shulker)
 * @param ceilingCollision  the swept box, moved up by 0.001, collides with a block
 * @param lowCeiling        a block lies within 0.6 above the swept box (vanilla can cancel a jump there while
 *                          keeping its sprint boost)
 * @param blockFriction     friction of the block supporting the player (0.6 default, 0.98 ice, 0.989 blue ice,
 *                          0.8 slime); report the highest friction under the swept box
 * @param movementSpeed     the {@code movement_speed} attribute value as the server sees it
 * @param sprinting         whether the server thinks the player sprints ({@code movementSpeed} then already
 *                          contains the sprint modifier; if not, the engine allows it anyway, since sprint state
 *                          can lag by a packet)
 * @param jumpStrength      the {@code jump_strength} attribute times the jump factor of the block underneath
 *                          (0.42 default, 0.21 on honey)
 * @param jumpBoostAmplifier amplifier of the jump boost effect, or -1
 * @param gravity           the {@code gravity} attribute (0.08 default)
 * @param stepHeight        the {@code step_height} attribute (0.6 default)
 * @param slowFalling       whether the slow falling effect is active
 * @param width             box width for the current pose (0.6)
 * @param height            box height for the current pose (1.8 standing, 1.5 sneaking, 0.6 swimming/crawling)
 * @param collidingEntities pushable entities overlapping the player (each may push up to 0.05 per tick)
 * @param exemptions        situations whose physics the checks do not model
 */
public record MovementContext(boolean serverOnGround, boolean ceilingCollision, boolean lowCeiling,
                              double blockFriction,
                              double movementSpeed, boolean sprinting, double jumpStrength, int jumpBoostAmplifier,
                              double gravity, double stepHeight, boolean slowFalling, double width, double height,
                              int collidingEntities, Set<Exemption> exemptions) {

    public static final double DEFAULT_FRICTION = 0.6;
    public static final double DEFAULT_MOVEMENT_SPEED = 0.1;
    public static final double DEFAULT_JUMP_STRENGTH = 0.41999998688697815;
    public static final double DEFAULT_GRAVITY = 0.08;
    public static final double DEFAULT_STEP_HEIGHT = 0.6;
    public static final double PLAYER_WIDTH = 0.6;
    public static final double PLAYER_HEIGHT = 1.8;

    public MovementContext {
        exemptions = exemptions == null || exemptions.isEmpty()
                ? Collections.emptySet()
                : Collections.unmodifiableSet(EnumSet.copyOf(exemptions));
        if (!(blockFriction > 0.0) || blockFriction > 1.0) {
            throw new IllegalArgumentException("blockFriction must be in (0, 1]: " + blockFriction);
        }
    }

    public boolean exempt() {
        return !exemptions.isEmpty();
    }

    /** Vertical velocity of a jump from this state: {@code jumpStrength + 0.1 * (amplifier + 1)}. */
    public double jumpVelocity() {
        // LivingEntity.getJumpPower() works in float.
        float boost = jumpBoostAmplifier >= 0 ? 0.1f * (jumpBoostAmplifier + 1.0f) : 0.0f;
        return (float) jumpStrength + boost;
    }

    public static Builder builder() {
        return new Builder();
    }

    public Builder toBuilder() {
        Builder b = new Builder();
        b.serverOnGround = serverOnGround;
        b.ceilingCollision = ceilingCollision;
        b.lowCeiling = lowCeiling;
        b.blockFriction = blockFriction;
        b.movementSpeed = movementSpeed;
        b.sprinting = sprinting;
        b.jumpStrength = jumpStrength;
        b.jumpBoostAmplifier = jumpBoostAmplifier;
        b.gravity = gravity;
        b.stepHeight = stepHeight;
        b.slowFalling = slowFalling;
        b.width = width;
        b.height = height;
        b.collidingEntities = collidingEntities;
        b.exemptions = exemptions.isEmpty() ? EnumSet.noneOf(Exemption.class) : EnumSet.copyOf(exemptions);
        return b;
    }

    /** Mutable builder; not thread safe. */
    public static final class Builder {
        private boolean serverOnGround;
        private boolean ceilingCollision;
        private boolean lowCeiling;
        private double blockFriction = DEFAULT_FRICTION;
        private double movementSpeed = DEFAULT_MOVEMENT_SPEED;
        private boolean sprinting;
        private double jumpStrength = DEFAULT_JUMP_STRENGTH;
        private int jumpBoostAmplifier = -1;
        private double gravity = DEFAULT_GRAVITY;
        private double stepHeight = DEFAULT_STEP_HEIGHT;
        private boolean slowFalling;
        private double width = PLAYER_WIDTH;
        private double height = PLAYER_HEIGHT;
        private int collidingEntities;
        private EnumSet<Exemption> exemptions = EnumSet.noneOf(Exemption.class);

        private Builder() {
        }

        public Builder serverOnGround(boolean v) { serverOnGround = v; return this; }
        public Builder ceilingCollision(boolean v) { ceilingCollision = v; return this; }
        public Builder lowCeiling(boolean v) { lowCeiling = v; return this; }
        public Builder blockFriction(double v) { blockFriction = v; return this; }
        public Builder movementSpeed(double v) { movementSpeed = v; return this; }
        public Builder sprinting(boolean v) { sprinting = v; return this; }
        public Builder jumpStrength(double v) { jumpStrength = v; return this; }
        public Builder jumpBoostAmplifier(int v) { jumpBoostAmplifier = v; return this; }
        public Builder gravity(double v) { gravity = v; return this; }
        public Builder stepHeight(double v) { stepHeight = v; return this; }
        public Builder slowFalling(boolean v) { slowFalling = v; return this; }
        public Builder width(double v) { width = v; return this; }
        public Builder height(double v) { height = v; return this; }
        public Builder collidingEntities(int v) { collidingEntities = v; return this; }
        public Builder exempt(Exemption e) { exemptions.add(e); return this; }
        public Builder exemptions(Set<Exemption> v) {
            exemptions = v.isEmpty() ? EnumSet.noneOf(Exemption.class) : EnumSet.copyOf(v);
            return this;
        }

        public MovementContext build() {
            return new MovementContext(serverOnGround, ceilingCollision, lowCeiling, blockFriction, movementSpeed,
                    sprinting,
                    jumpStrength, jumpBoostAmplifier, gravity, stepHeight, slowFalling, width, height,
                    collidingEntities, exemptions);
        }
    }
}
