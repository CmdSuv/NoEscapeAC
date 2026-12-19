package io.github.cmdsuv.noescape.mc.core;

/**
 * Situations whose physics the movement checks do not model. While any exemption is present the movement checks
 * are skipped and the state is rebased; after it ends the engine keeps a grace window
 * ({@link EngineConfig#graceTicks()}) in which only the lenient horizontal bound applies.
 */
public enum Exemption {
    /** Feet or eyes in water or lava. */
    LIQUID,
    /** Ladder, vine, scaffolding or another climbable block. */
    CLIMBING,
    /** Cobweb, powder snow, sweet berry bush or another block that scales motion. */
    STUCK_IN_BLOCK,
    /** Slime block, bed or another block that bounces. */
    BOUNCE_BLOCK,
    /** Bubble column. */
    BUBBLE_COLUMN,
    /** Honey block wall sliding. */
    HONEY_SLIDE,
    /** Levitation effect (including the client-side tail after removal). */
    LEVITATION,
    /** Elytra gliding. */
    GLIDING,
    /** Riptide trident spin. */
    RIPTIDE,
    /** Riding a vehicle or another entity. */
    VEHICLE,
    /** Creative or spectator flight, or flight granted by a plugin. */
    FLIGHT_ALLOWED,
    /** Moved by a piston or another block entity. */
    PISTON,
    /** Dead, respawning or in a non-survival state that ignores physics. */
    DEAD,
    /** The chunk under the player is not loaded on the server. */
    UNLOADED_CHUNK,
    /** Looking through a spyglass (changes the mouse sensitivity step). */
    SCOPING,
    /** Anything else the adapter wants the movement checks to ignore. */
    OTHER
}
