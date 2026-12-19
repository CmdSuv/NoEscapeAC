package io.github.cmdsuv.noescape.mc.core;

/**
 * Receives the engine's findings. Called on whichever thread fed the event (netty or region thread), never while
 * the engine holds a player's lock, so implementations may call back into the engine. Implementations must be
 * thread safe and should hand slow work (database, webhooks) to an executor.
 */
public interface ViolationSink {

    void onViolation(Violation violation);

    default void onCorroboration(Corroboration corroboration) {
    }

    ViolationSink NONE = violation -> { };
}
