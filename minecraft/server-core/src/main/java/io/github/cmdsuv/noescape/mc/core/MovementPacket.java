package io.github.cmdsuv.noescape.mc.core;

/**
 * One serverbound movement packet ({@code ServerboundMovePlayerPacket}: Pos, PosRot, Rot or StatusOnly).
 *
 * @param nanos          network receive time from {@link System#nanoTime()} (taken on the netty thread, not on
 *                       the region thread, so server lag does not distort the timer check)
 * @param hasPosition    whether the packet carries a position
 * @param hasRotation    whether the packet carries a rotation
 * @param clientOnGround the client's onGround claim
 */
public record MovementPacket(long nanos, boolean hasPosition, double x, double y, double z,
                             boolean hasRotation, float yaw, float pitch, boolean clientOnGround) {

    public static MovementPacket position(long nanos, double x, double y, double z, boolean onGround) {
        return new MovementPacket(nanos, true, x, y, z, false, 0.0f, 0.0f, onGround);
    }

    public static MovementPacket positionRotation(long nanos, double x, double y, double z, float yaw, float pitch,
                                                  boolean onGround) {
        return new MovementPacket(nanos, true, x, y, z, true, yaw, pitch, onGround);
    }

    public static MovementPacket rotation(long nanos, float yaw, float pitch, boolean onGround) {
        return new MovementPacket(nanos, false, 0.0, 0.0, 0.0, true, yaw, pitch, onGround);
    }

    public static MovementPacket status(long nanos, boolean onGround) {
        return new MovementPacket(nanos, false, 0.0, 0.0, 0.0, false, 0.0f, 0.0f, onGround);
    }
}
