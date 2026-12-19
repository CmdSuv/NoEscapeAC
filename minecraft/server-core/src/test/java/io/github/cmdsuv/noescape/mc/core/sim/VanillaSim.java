package io.github.cmdsuv.noescape.mc.core.sim;

import io.github.cmdsuv.noescape.mc.core.MovementContext;
import io.github.cmdsuv.noescape.mc.core.geom.Box;
import io.github.cmdsuv.noescape.mc.core.geom.Vec3;

import java.util.ArrayList;
import java.util.List;

/**
 * Forward simulation of the vanilla 1.21 client for one player: {@code LocalPlayer.tick} → {@code aiStep} →
 * {@code travel} → {@code Entity.move} (with step-up) → {@code sendPosition}. It is written independently of the
 * checks (which only bound motion) and is what the legitimate-traffic tests are made of. Cheat switches change
 * exactly one thing each, the way a hacked client does.
 */
public final class VanillaSim {

    /** One tick of player input. */
    public record Input(float forward, float strafe, boolean jump, boolean sprint, float yaw) {
        public static Input idle(float yaw) {
            return new Input(0, 0, false, false, yaw);
        }
    }

    /** What the client sent this tick; {@link #any()} is false when it sent nothing. */
    public record Sent(boolean hasPosition, boolean hasRotation, boolean statusOnly, double x, double y, double z,
                       float yaw, float pitch, boolean onGround) {
        public boolean any() {
            return hasPosition || hasRotation || statusOnly;
        }
    }

    private static final double PLAYER_WIDTH = 0.6;
    private static final double PLAYER_HEIGHT = 1.8;

    private final TestWorld world;

    public double x;
    public double y;
    public double z;
    public double vx;
    public double vy;
    public double vz;
    public float yaw;
    public float pitch;
    public boolean onGround;
    public boolean sprinting;

    public int speedAmplifier = -1;
    public int jumpAmplifier = -1;
    public boolean slowFalling;
    public double gravity = 0.08;
    public double jumpStrength = MovementContext.DEFAULT_JUMP_STRENGTH;
    public double stepHeight = 0.6;
    private int noJumpDelay;

    private double xLast;
    private double yLast;
    private double zLast;
    private float yawLast;
    private float pitchLast;
    private int positionReminder;
    private boolean lastOnGround;
    private double serverPrevX;
    private double serverPrevZ;

    /* Cheats: each changes one aspect of the client. */
    public double cheatHorizontalScale = 1.0;
    public boolean cheatHover;
    public double cheatGlideFloor = Double.NaN;
    public double cheatJumpPower = Double.NaN;
    public boolean cheatNoFall;
    /** Climbs this far every tick and claims ground, as if stepping up onto nothing (step-fly). */
    public double cheatAirStep;
    /** On the next tick only, climbs 0.6 and claims ground without any block to step onto. */
    public boolean cheatFakeStepOnce;

    public VanillaSim(TestWorld world, double x, double y, double z) {
        this.world = world;
        this.x = x;
        this.y = y;
        this.z = z;
        this.xLast = x;
        this.yLast = y;
        this.zLast = z;
        this.serverPrevX = x;
        this.serverPrevZ = z;
        this.onGround = world.grounded(box());
        this.lastOnGround = onGround;
    }

    public Box box() {
        return Box.ofEntity(x, y, z, PLAYER_WIDTH, PLAYER_HEIGHT);
    }

    public Vec3 position() {
        return new Vec3(x, y, z);
    }

    public double movementSpeedAttribute() {
        double speed = 0.1;
        if (speedAmplifier >= 0) {
            speed *= 1.0 + 0.2 * (speedAmplifier + 1);
        }
        if (sprinting) {
            speed *= 1.3;
        }
        return speed;
    }

    /**
     * The context a server adapter computes for the current position, knowing the previous position it accepted
     * (for the vertical-before-horizontal collision order).
     */
    public MovementContext serverContext() {
        Box swept = box().union(Box.ofEntity(serverPrevX, y, serverPrevZ, PLAYER_WIDTH, PLAYER_HEIGHT));
        return MovementContext.builder()
                .serverOnGround(world.grounded(swept))
                .ceilingCollision(world.ceiling(swept))
                .lowCeiling(world.collides(headroom(swept)))
                .blockFriction(world.maxFrictionUnder(swept))
                .movementSpeed(movementSpeedAttribute())
                .sprinting(sprinting)
                .jumpStrength(MovementContext.DEFAULT_JUMP_STRENGTH)
                .jumpBoostAmplifier(jumpAmplifier)
                .gravity(gravity)
                .stepHeight(0.6)
                .slowFalling(slowFalling)
                .build();
    }

    private static Box headroom(Box b) {
        return new Box(b.minX(), b.maxY(), b.minZ(), b.maxX(), b.maxY() + 0.6, b.maxZ());
    }

    /** {@code ClientPacketListener.handleMovePlayer} for an absolute teleport; returns the confirmation packet. */
    public Sent teleport(Vec3 to) {
        x = to.x();
        y = to.y();
        z = to.z();
        serverPrevX = x;
        serverPrevZ = z;
        vx = 0.0;
        vy = 0.0;
        vz = 0.0;
        return new Sent(true, true, false, x, y, z, yaw, pitch, false);
    }

    /** {@code ClientboundSetEntityMotionPacket}: replaces the velocity. */
    public void setVelocity(double nx, double ny, double nz) {
        vx = nx;
        vy = ny;
        vz = nz;
    }

    public Sent tick(Input in) {
        yaw = in.yaw();
        sprinting = in.sprint() && in.forward() > 0.0f;

        // LivingEntity.aiStep
        if (noJumpDelay > 0) {
            noJumpDelay--;
        }
        if (vx * vx + vz * vz < 9.0e-6) {
            vx = 0.0;
            vz = 0.0;
        }
        if (Math.abs(vy) < 0.003) {
            vy = 0.0;
        }
        if (in.jump()) {
            if (onGround && noJumpDelay == 0) {
                jumpFromGround();
                noJumpDelay = 10;
            }
        } else {
            noJumpDelay = 0;
        }
        float strafe = in.strafe() * 0.98f;
        float forward = in.forward() * 0.98f;
        travel(strafe, forward);
        if (cheatAirStep > 0.0 || cheatFakeStepOnce) {
            y += cheatFakeStepOnce ? 0.6 : cheatAirStep;
            cheatFakeStepOnce = false;
            vy = 0.0;
            onGround = true;
        }
        return sendPosition();
    }

    private void jumpFromGround() {
        float power = Double.isNaN(cheatJumpPower)
                ? (float) jumpStrength + (jumpAmplifier >= 0 ? 0.1f * (jumpAmplifier + 1.0f) : 0.0f)
                : (float) cheatJumpPower;
        vy = Math.max(power, vy);
        if (sprinting) {
            float f = yaw * ((float) Math.PI / 180.0f);
            vx += -Mth.sin(f) * 0.2;
            vz += Mth.cos(f) * 0.2;
        }
    }

    private void travel(float strafe, float forward) {
        float friction = onGround ? (float) world.clientFriction(box(), x, y, z) : 1.0f;
        float factor = friction * 0.91f;
        float accel = onGround
                ? (float) movementSpeedAttribute() * (0.21600002f / (friction * friction * friction))
                : (sprinting ? 0.025999999f : 0.02f);
        moveRelative(accel, strafe, forward);
        if (cheatHorizontalScale != 1.0) {
            vx *= cheatHorizontalScale;
            vz *= cheatHorizontalScale;
        }
        move(vx, vy, vz);
        double g = slowFalling && vy <= 0.0 ? Math.min(gravity, 0.01) : gravity;
        vy = (vy - g) * 0.98f;
        vx *= factor;
        vz *= factor;
        if (cheatHover && !world.grounded(box())) {
            vy = 0.0;
        }
        if (!Double.isNaN(cheatGlideFloor) && !onGround) {
            vy = Math.max(vy, cheatGlideFloor);
        }
    }

    private void moveRelative(float speed, float strafe, float forward) {
        double ix = strafe;
        double iz = forward;
        double lenSq = ix * ix + iz * iz;
        if (lenSq < 1.0e-7) {
            return;
        }
        if (lenSq > 1.0) {
            double len = Math.sqrt(lenSq);
            ix /= len;
            iz /= len;
        }
        ix *= speed;
        iz *= speed;
        float s = Mth.sin(yaw * ((float) Math.PI / 180.0f));
        float c = Mth.cos(yaw * ((float) Math.PI / 180.0f));
        vx += ix * c - iz * s;
        vz += iz * c + ix * s;
    }

    /* ------------------------------------------------------------------ Entity.move */

    private void move(double mx, double my, double mz) {
        Vec3 movement = new Vec3(mx, my, mz);
        Vec3 col = collide(movement);
        double lenSq = col.x() * col.x() + col.y() * col.y() + col.z() * col.z();
        double moveSq = mx * mx + my * my + mz * mz;
        if (lenSq > 1.0e-7 || moveSq - lenSq < 1.0e-7) {
            x += col.x();
            y += col.y();
            z += col.z();
        }
        boolean xCollision = Math.abs(mx - col.x()) >= 1.0e-5;
        boolean zCollision = Math.abs(mz - col.z()) >= 1.0e-5;
        boolean verticalCollision = my != col.y();
        onGround = verticalCollision && my < 0.0;
        if (xCollision) {
            vx = 0.0;
        }
        if (zCollision) {
            vz = 0.0;
        }
        if (my != col.y()) {
            vy = 0.0;
        }
    }

    private Vec3 collide(Vec3 movement) {
        Box box = box();
        if (movement.x() == 0.0 && movement.y() == 0.0 && movement.z() == 0.0) {
            return movement;
        }
        List<Box> shapes = world.boxes(expandTowards(box, movement.x(), movement.y(), movement.z()));
        Vec3 result = collideWithShapes(movement, box, shapes);
        boolean xc = movement.x() != result.x();
        boolean yc = movement.y() != result.y();
        boolean zc = movement.z() != result.z();
        boolean below = yc && movement.y() < 0.0;
        if (stepHeight > 0.0 && (below || onGround) && (xc || zc)) {
            Box base = below ? box.move(0.0, result.y(), 0.0) : box;
            Box region = expandTowards(base, movement.x(), stepHeight, movement.z());
            if (!below) {
                region = expandTowards(region, 0.0, -9.999999747378752e-6, 0.0);
            }
            List<Box> stepShapes = world.boxes(region);
            float current = (float) result.y();
            for (float h : stepHeights(base, stepShapes, (float) stepHeight, current)) {
                Vec3 stepped = collideWithShapes(new Vec3(movement.x(), h, movement.z()), base, stepShapes);
                if (horizontalSq(stepped) > horizontalSq(result)) {
                    double d = box.minY() - base.minY();
                    return stepped.add(0.0, -d, 0.0);
                }
            }
        }
        return result;
    }

    private static double horizontalSq(Vec3 v) {
        return v.x() * v.x() + v.z() * v.z();
    }

    private static float[] stepHeights(Box base, List<Box> shapes, float max, float current) {
        List<Float> heights = new ArrayList<>();
        for (Box s : shapes) {
            for (double coord : new double[] {s.minY(), s.maxY()}) {
                float h = (float) (coord - base.minY());
                if (h < 0.0f || h == current) {
                    continue;
                }
                if (h > max) {
                    break;
                }
                if (!heights.contains(h)) {
                    heights.add(h);
                }
            }
        }
        float[] out = new float[heights.size()];
        for (int i = 0; i < out.length; i++) {
            out[i] = heights.get(i);
        }
        java.util.Arrays.sort(out);
        return out;
    }

    private static Vec3 collideWithShapes(Vec3 movement, Box box, List<Box> shapes) {
        if (shapes.isEmpty()) {
            return movement;
        }
        double rx = 0.0;
        double ry = 0.0;
        double rz = 0.0;
        if (movement.y() != 0.0) {
            ry = collideAxis(1, box, shapes, movement.y());
        }
        boolean zFirst = Math.abs(movement.x()) < Math.abs(movement.z());
        if (zFirst) {
            if (movement.z() != 0.0) {
                rz = collideAxis(2, box.move(rx, ry, rz), shapes, movement.z());
            }
            if (movement.x() != 0.0) {
                rx = collideAxis(0, box.move(rx, ry, rz), shapes, movement.x());
            }
        } else {
            if (movement.x() != 0.0) {
                rx = collideAxis(0, box.move(rx, ry, rz), shapes, movement.x());
            }
            if (movement.z() != 0.0) {
                rz = collideAxis(2, box.move(rx, ry, rz), shapes, movement.z());
            }
        }
        return new Vec3(rx, ry, rz);
    }

    private static double collideAxis(int axis, Box box, List<Box> shapes, double d) {
        final double eps = 1.0e-7;
        for (Box s : shapes) {
            if (Math.abs(d) < eps) {
                return 0.0;
            }
            if (!overlapsOthers(axis, box, s, eps)) {
                continue;
            }
            double bMin = min(box, axis);
            double bMax = max(box, axis);
            double sMin = min(s, axis);
            double sMax = max(s, axis);
            if (d > 0.0 && sMin >= bMax - eps) {
                d = Math.min(d, sMin - bMax);
            } else if (d < 0.0 && sMax <= bMin + eps) {
                d = Math.max(d, sMax - bMin);
            }
        }
        return Math.abs(d) < eps ? 0.0 : d;
    }

    private static boolean overlapsOthers(int axis, Box a, Box b, double eps) {
        for (int other = 0; other < 3; other++) {
            if (other == axis) {
                continue;
            }
            if (!(max(a, other) - eps > min(b, other) && min(a, other) + eps < max(b, other))) {
                return false;
            }
        }
        return true;
    }

    private static double min(Box b, int axis) {
        return axis == 0 ? b.minX() : axis == 1 ? b.minY() : b.minZ();
    }

    private static double max(Box b, int axis) {
        return axis == 0 ? b.maxX() : axis == 1 ? b.maxY() : b.maxZ();
    }

    private static Box expandTowards(Box b, double dx, double dy, double dz) {
        return new Box(dx < 0 ? b.minX() + dx : b.minX(), dy < 0 ? b.minY() + dy : b.minY(),
                dz < 0 ? b.minZ() + dz : b.minZ(), dx > 0 ? b.maxX() + dx : b.maxX(),
                dy > 0 ? b.maxY() + dy : b.maxY(), dz > 0 ? b.maxZ() + dz : b.maxZ());
    }

    /* ------------------------------------------------------------------ LocalPlayer.sendPosition */

    private Sent sendPosition() {
        double dx = x - xLast;
        double dy = y - yLast;
        double dz = z - zLast;
        double dYaw = yaw - yawLast;
        double dPitch = pitch - pitchLast;
        positionReminder++;
        boolean pos = dx * dx + dy * dy + dz * dz > 2.0e-4 * 2.0e-4 || positionReminder >= 20;
        boolean rot = dYaw != 0.0 || dPitch != 0.0;
        boolean claim = onGround || cheatNoFall;
        boolean status = !pos && !rot && lastOnGround != claim;
        serverPrevX = xLast;
        serverPrevZ = zLast;
        if (pos) {
            xLast = x;
            yLast = y;
            zLast = z;
            positionReminder = 0;
        }
        if (rot) {
            yawLast = yaw;
            pitchLast = pitch;
        }
        lastOnGround = claim;
        return new Sent(pos, rot, status, x, y, z, yaw, pitch, claim);
    }
}
