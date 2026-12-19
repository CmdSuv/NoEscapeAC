package io.github.cmdsuv.noescape.mc.core;

import io.github.cmdsuv.noescape.mc.core.geom.Box;

import java.util.ArrayList;
import java.util.List;

/**
 * Ring buffer of a player's accepted bounding boxes, used when the player is the target of an attack. Other
 * clients see the player interpolated between server positions, so lookups return the union of each pair of
 * consecutive boxes: every interpolated box lies inside it.
 */
final class PositionHistory {

    private final long[] times;
    private final Box[] boxes;
    private int head;
    private int size;

    PositionHistory(int capacity) {
        times = new long[capacity];
        boxes = new Box[capacity];
    }

    void record(long nanos, Box box) {
        times[head] = nanos;
        boxes[head] = box;
        head = (head + 1) % times.length;
        size = Math.min(size + 1, times.length);
    }

    void clear() {
        size = 0;
    }

    /**
     * Boxes covering every position the player may have been seen at since {@code cutoff}: all samples newer than
     * the cutoff plus the one before it (the player stood there until the next sample arrived).
     */
    List<Box> boxesSince(long cutoff) {
        List<Box> out = new ArrayList<>();
        if (size == 0) {
            return out;
        }
        Box newer = null;
        for (int i = 0; i < size; i++) {
            int idx = Math.floorMod(head - 1 - i, times.length);
            Box box = boxes[idx];
            out.add(newer == null ? box : box.union(newer));
            newer = box;
            if (times[idx] < cutoff) {
                break;
            }
        }
        return out;
    }
}
