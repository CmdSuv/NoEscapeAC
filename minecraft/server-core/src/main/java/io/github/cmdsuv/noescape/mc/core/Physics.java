package io.github.cmdsuv.noescape.mc.core;

/**
 * Vanilla 1.21 player physics constants, with the client's float arithmetic where it matters
 * ({@code LivingEntity.travel}, {@code getFrictionInfluencedSpeed}, {@code Player.getFlyingSpeed}).
 */
final class Physics {

    /** Horizontal drag in air and the factor ground friction is multiplied with ({@code 0.91F}). */
    static final double AIR_FRICTION = 0.91f;
    /** Vertical drag applied after gravity ({@code 0.98F}). */
    static final double VERTICAL_DRAG = 0.98f;
    /** Air acceleration while sprinting ({@code 0.025999999F}); walking uses 0.02. */
    static final double AIR_ACCELERATION_SPRINT = 0.025999999f;
    /** The sprint attribute modifier (+30%, multiply total). */
    static final double SPRINT_MULTIPLIER = 1.3;
    /** Horizontal boost of a sprint jump. */
    static final double SPRINT_JUMP_BOOST = 0.2;
    /** Gravity cap while slow falling and not moving up. */
    static final double SLOW_FALLING_GRAVITY = 0.01;
    /** Largest push one overlapping entity applies per tick. */
    static final double ENTITY_PUSH = 0.05;
    /** Velocity components below these are zeroed at the start of a tick (1.9+ uses 0.003, 1.8 used 0.005). */
    static final double[] ZERO_THRESHOLDS = {0.003, 0.005};
    /** Per-tick fall of a client whose chunk is not loaded yet ({@code -0.1 * 0.98F}). */
    static final double UNLOADED_CHUNK_FALL = -0.1 * (double) 0.98f;
    /** Length of one client tick. */
    static final long TICK_NANOS = 50_000_000L;

    private Physics() {
    }

    /** Ground acceleration for the given movement speed and block friction ({@code speed * 0.21600002F / f^3}). */
    static double groundAcceleration(double movementSpeed, double friction) {
        float f = (float) friction;
        return (float) movementSpeed * (0.21600002f / (f * f * f));
    }

    /** Horizontal friction factor applied after a tick that started on ground ({@code friction * 0.91F}). */
    static double groundFrictionFactor(double friction) {
        return (float) friction * 0.91f;
    }

    /** Start velocity of the next tick from the post-move vertical velocity of this tick. */
    static double nextVerticalVelocity(double postMoveVy, double gravity, boolean slowFalling) {
        double g = slowFalling && postMoveVy <= 0.0 ? Math.min(gravity, SLOW_FALLING_GRAVITY) : gravity;
        return (postMoveVy - g) * VERTICAL_DRAG;
    }
}
