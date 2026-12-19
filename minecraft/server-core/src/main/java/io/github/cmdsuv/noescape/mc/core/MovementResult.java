package io.github.cmdsuv.noescape.mc.core;

import io.github.cmdsuv.noescape.mc.core.geom.Vec3;

/**
 * What the adapter should do with a movement packet. A setback means: teleport the player to {@link #setbackTo()}
 * (the last position that passed every movement check). The engine already expects that teleport, so the
 * adapter may report it through {@link CheckEngine#onTeleport} or not; both work.
 */
public record MovementResult(boolean setback, Vec3 setbackTo) {

    public static final MovementResult ACCEPT = new MovementResult(false, null);

    public static MovementResult setbackTo(Vec3 position) {
        return new MovementResult(true, position);
    }
}
