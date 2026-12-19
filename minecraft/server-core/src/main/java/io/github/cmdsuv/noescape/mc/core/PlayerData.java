package io.github.cmdsuv.noescape.mc.core;

import java.util.UUID;

/**
 * All per-player state. Every access happens while holding the instance's monitor; the engine never holds two
 * players' monitors at once.
 */
final class PlayerData {

    private static final int HISTORY_SAMPLES = 64;

    final UUID id;
    final Evidence evidence;
    final PositionHistory history;
    final MovementCheck movement;
    final TimerCheck timer;
    final RotationCheck rotation;
    final CombatCheck combat;
    final ClickCheck clicks;

    PlayerData(UUID id, EngineConfig config) {
        this.id = id;
        this.evidence = new Evidence(id, config);
        this.history = new PositionHistory(HISTORY_SAMPLES);
        this.movement = new MovementCheck(config, evidence, history);
        this.timer = new TimerCheck(config, evidence);
        this.rotation = new RotationCheck(config, evidence);
        this.combat = new CombatCheck(config, evidence);
        this.clicks = new ClickCheck(config, evidence);
    }
}
