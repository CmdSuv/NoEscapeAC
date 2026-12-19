package io.github.cmdsuv.noescape.mc.core.sim;

/** The client's table-based trigonometry ({@code net.minecraft.util.Mth}). */
final class Mth {

    private static final float[] SIN = new float[65536];

    static {
        for (int i = 0; i < SIN.length; i++) {
            SIN[i] = (float) Math.sin(i * Math.PI * 2.0 / 65536.0);
        }
    }

    private Mth() {
    }

    static float sin(float f) {
        return SIN[(int) (f * 10430.378f) & 65535];
    }

    static float cos(float f) {
        return SIN[(int) (f * 10430.378f + 16384.0f) & 65535];
    }
}
