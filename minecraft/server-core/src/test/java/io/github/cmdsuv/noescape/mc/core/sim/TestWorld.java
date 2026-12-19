package io.github.cmdsuv.noescape.mc.core.sim;

import io.github.cmdsuv.noescape.mc.core.geom.Box;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** A small voxel world with the collision shapes and frictions the tests need. */
public final class TestWorld {

    public enum Block {
        STONE(0.6, 1.0),
        ICE(0.98, 1.0),
        BLUE_ICE(0.989, 1.0),
        SLAB(0.6, 0.5);

        final double friction;
        final double height;

        Block(double friction, double height) {
            this.friction = friction;
            this.height = height;
        }
    }

    private final Map<Long, Block> blocks = new HashMap<>();

    private static long key(int x, int y, int z) {
        return ((long) (x & 0x3FFFFFF) << 38) | ((long) (z & 0x3FFFFFF) << 12) | (y & 0xFFF);
    }

    public TestWorld set(int x, int y, int z, Block block) {
        if (block == null) {
            blocks.remove(key(x, y, z));
        } else {
            blocks.put(key(x, y, z), block);
        }
        return this;
    }

    public TestWorld fill(int x0, int y0, int z0, int x1, int y1, int z1, Block block) {
        for (int x = Math.min(x0, x1); x <= Math.max(x0, x1); x++) {
            for (int y = Math.min(y0, y1); y <= Math.max(y0, y1); y++) {
                for (int z = Math.min(z0, z1); z <= Math.max(z0, z1); z++) {
                    set(x, y, z, block);
                }
            }
        }
        return this;
    }

    private Block floor;

    /** An endless stone floor whose top is at y = 0 (blocks set at y = -1 replace it). */
    public static TestWorld flat() {
        TestWorld world = new TestWorld();
        world.floor = Block.STONE;
        return world;
    }

    public Block get(int x, int y, int z) {
        Block b = blocks.get(key(x, y, z));
        return b == null && y == -1 ? floor : b;
    }

    /** Collision boxes of every block intersecting {@code region}. */
    public List<Box> boxes(Box region) {
        List<Box> out = new ArrayList<>();
        int x0 = (int) Math.floor(region.minX()) - 1;
        int y0 = (int) Math.floor(region.minY()) - 1;
        int z0 = (int) Math.floor(region.minZ()) - 1;
        int x1 = (int) Math.floor(region.maxX()) + 1;
        int y1 = (int) Math.floor(region.maxY()) + 1;
        int z1 = (int) Math.floor(region.maxZ()) + 1;
        for (int x = x0; x <= x1; x++) {
            for (int y = y0; y <= y1; y++) {
                for (int z = z0; z <= z1; z++) {
                    Block b = get(x, y, z);
                    if (b == null) {
                        continue;
                    }
                    Box box = new Box(x, y, z, x + 1.0, y + b.height, z + 1.0);
                    if (box.intersects(region)) {
                        out.add(box);
                    }
                }
            }
        }
        return out;
    }

    public boolean collides(Box box) {
        return !boxes(box).isEmpty();
    }

    /** What an adapter reports as server ground: the box moved down by 0.001 collides. */
    public boolean grounded(Box box) {
        return collides(box.move(0.0, -1.0e-3, 0.0));
    }

    public boolean ceiling(Box box) {
        return collides(box.move(0.0, 1.0e-3, 0.0));
    }

    /** Highest friction under either box (adapter view). */
    /** Highest friction of the blocks under the footprint at {@code floor(y - 0.500001)} (adapter view). */
    public double maxFrictionUnder(Box box) {
        int y = (int) Math.floor(box.minY() - 0.500001);
        double friction = 0.6;
        for (int x = (int) Math.floor(box.minX()); x <= (int) Math.floor(box.maxX()); x++) {
            for (int z = (int) Math.floor(box.minZ()); z <= (int) Math.floor(box.maxZ()); z++) {
                Block b = get(x, y, z);
                if (b != null) {
                    friction = Math.max(friction, b.friction);
                }
            }
        }
        return friction;
    }

    /**
     * Friction the vanilla client uses: the block under the supporting block closest to the player
     * ({@code Entity.getBlockPosBelowThatAffectsMyMovement}).
     */
    public double clientFriction(Box box, double x, double y, double z) {
        Box below = new Box(box.minX(), box.minY() - 1.0e-6, box.minZ(), box.maxX(), box.minY(), box.maxZ());
        int bestX = (int) Math.floor(x);
        int bestZ = (int) Math.floor(z);
        double best = Double.POSITIVE_INFINITY;
        for (Box b : boxes(below)) {
            double cx = Math.floor(b.minX()) + 0.5;
            double cy = Math.floor(b.minY()) + 0.5;
            double cz = Math.floor(b.minZ()) + 0.5;
            double dist = (cx - x) * (cx - x) + (cy - y) * (cy - y) + (cz - z) * (cz - z);
            if (dist < best) {
                best = dist;
                bestX = (int) Math.floor(b.minX());
                bestZ = (int) Math.floor(b.minZ());
            }
        }
        Block b = get(bestX, (int) Math.floor(y - 0.500001), bestZ);
        return b == null ? 0.6 : b.friction;
    }
}
