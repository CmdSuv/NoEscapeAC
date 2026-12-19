package io.github.cmdsuv.noescape.mc.core.geom;

/** Axis-aligned bounding box. Instances are immutable; min <= max on every axis. */
public record Box(double minX, double minY, double minZ, double maxX, double maxY, double maxZ) {

    public Box {
        if (minX > maxX || minY > maxY || minZ > maxZ) {
            throw new IllegalArgumentException("inverted box");
        }
    }

    /** The box of an entity standing at {@code (x, y, z)} (feet position) with the given width and height. */
    public static Box ofEntity(double x, double y, double z, double width, double height) {
        double half = width / 2.0;
        return new Box(x - half, y, z - half, x + half, y + height, z + half);
    }

    public Box inflate(double amount) {
        return new Box(minX - amount, minY - amount, minZ - amount, maxX + amount, maxY + amount, maxZ + amount);
    }

    public Box move(double dx, double dy, double dz) {
        return new Box(minX + dx, minY + dy, minZ + dz, maxX + dx, maxY + dy, maxZ + dz);
    }

    /** Smallest box containing both boxes. */
    public Box union(Box o) {
        return new Box(Math.min(minX, o.minX), Math.min(minY, o.minY), Math.min(minZ, o.minZ),
                Math.max(maxX, o.maxX), Math.max(maxY, o.maxY), Math.max(maxZ, o.maxZ));
    }

    public boolean intersects(Box o) {
        return minX < o.maxX && maxX > o.minX && minY < o.maxY && maxY > o.minY && minZ < o.maxZ && maxZ > o.minZ;
    }

    public boolean contains(Vec3 p) {
        return p.x() >= minX && p.x() <= maxX && p.y() >= minY && p.y() <= maxY && p.z() >= minZ && p.z() <= maxZ;
    }

    /** Euclidean distance from a point to the closest point of this box (0 when inside). */
    public double distanceTo(Vec3 p) {
        double dx = Math.max(0.0, Math.max(minX - p.x(), p.x() - maxX));
        double dy = Math.max(0.0, Math.max(minY - p.y(), p.y() - maxY));
        double dz = Math.max(0.0, Math.max(minZ - p.z(), p.z() - maxZ));
        return Math.sqrt(dx * dx + dy * dy + dz * dz);
    }

    /**
     * Slab test: distance along {@code direction} (a unit vector) from {@code origin} to the first point of this
     * box, 0 when the origin is inside, or {@code -1} when the ray misses or the hit is farther than
     * {@code maxDistance}.
     */
    public double rayIntersect(Vec3 origin, Vec3 direction, double maxDistance) {
        if (contains(origin)) {
            return 0.0;
        }
        double tMin = 0.0;
        double tMax = maxDistance;
        double[] o = {origin.x(), origin.y(), origin.z()};
        double[] d = {direction.x(), direction.y(), direction.z()};
        double[] lo = {minX, minY, minZ};
        double[] hi = {maxX, maxY, maxZ};
        for (int axis = 0; axis < 3; axis++) {
            if (Math.abs(d[axis]) < 1.0e-12) {
                if (o[axis] < lo[axis] || o[axis] > hi[axis]) {
                    return -1.0;
                }
                continue;
            }
            double inv = 1.0 / d[axis];
            double t1 = (lo[axis] - o[axis]) * inv;
            double t2 = (hi[axis] - o[axis]) * inv;
            if (t1 > t2) {
                double tmp = t1;
                t1 = t2;
                t2 = tmp;
            }
            tMin = Math.max(tMin, t1);
            tMax = Math.min(tMax, t2);
            if (tMin > tMax) {
                return -1.0;
            }
        }
        return tMin;
    }
}
