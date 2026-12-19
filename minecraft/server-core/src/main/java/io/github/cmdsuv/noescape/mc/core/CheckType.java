package io.github.cmdsuv.noescape.mc.core;

/**
 * Every check the engine runs. A {@link Strength#STRONG} check only fails on movement or combat that vanilla
 * physics cannot produce; a {@link Strength#WEAK} check has known legitimate outliers (controllers, trackpads,
 * butterfly clicking) and never counts as full evidence on its own.
 */
public enum CheckType {
    /** Horizontal displacement above the vanilla acceleration and friction bound. */
    SPEED(Strength.STRONG),
    /** Vertical displacement no vanilla candidate (gravity, jump, step, landing, ceiling, knockback) explains. */
    VERTICAL(Strength.STRONG),
    /** Client claims to stand on ground where the server finds none (NoFall, ground spoof). */
    GROUND_SPOOF(Strength.STRONG),
    /** Client ticks faster than real time (timer, blink bursts beyond the lag allowance). */
    TIMER(Strength.STRONG),
    /** Attack from farther than the interaction range plus the latency-compensated target history. */
    REACH(Strength.STRONG),
    /** Attack whose crosshair ray misses the target with both the previous and the next rotation. */
    LOOK(Strength.STRONG),
    /** Pitch changes that are not multiples of any mouse-sensitivity step (aim assistance). */
    ROTATION_GCD(Strength.WEAK),
    /** Sustained click rate above the configured maximum. */
    CLICK_RATE(Strength.WEAK),
    /** Click intervals more regular than a human hand (fixed-delay autoclicker). */
    CLICK_CONSISTENCY(Strength.WEAK);

    /** How much a single check counts as evidence. */
    public enum Strength {
        STRONG(1.0),
        WEAK(0.5);

        private final double weight;

        Strength(double weight) {
            this.weight = weight;
        }

        public double weight() {
            return weight;
        }
    }

    private final Strength strength;

    CheckType(Strength strength) {
        this.strength = strength;
    }

    public Strength strength() {
        return strength;
    }
}
