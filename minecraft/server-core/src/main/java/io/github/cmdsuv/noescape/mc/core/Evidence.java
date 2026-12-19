package io.github.cmdsuv.noescape.mc.core;

import java.util.Collections;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.Map;
import java.util.UUID;

/**
 * Per-player violation levels and multi-check corroboration: one check alone produces alerts, only independent
 * checks agreeing within the window produce a {@link Corroboration}.
 */
final class Evidence {

    private final UUID player;
    private final EngineConfig config;
    private final EnumMap<CheckType, Double> levels = new EnumMap<>(CheckType.class);
    private final EnumMap<CheckType, Long> levelUpdated = new EnumMap<>(CheckType.class);
    private final EnumMap<CheckType, Long> lastFlag = new EnumMap<>(CheckType.class);
    private boolean corroborated;
    private long lastCorroboration;

    Evidence(UUID player, EngineConfig config) {
        this.player = player;
        this.config = config;
    }

    void flag(CheckType type, String detail, long nanos, Findings out) {
        double vl = level(type, nanos) + 1.0;
        levels.put(type, vl);
        levelUpdated.put(type, nanos);
        lastFlag.put(type, nanos);
        out.violations.add(new Violation(player, type, vl, detail, nanos));
        corroborate(nanos, out);
    }

    double level(CheckType type, long nanos) {
        Double vl = levels.get(type);
        if (vl == null) {
            return 0.0;
        }
        long since = Math.max(0L, nanos - levelUpdated.get(type));
        return Math.max(0.0, vl - since / 1.0e9 * config.vlDecayPerSecond());
    }

    Map<CheckType, Double> levels(long nanos) {
        EnumMap<CheckType, Double> out = new EnumMap<>(CheckType.class);
        for (CheckType type : levels.keySet()) {
            double vl = level(type, nanos);
            if (vl > 0.0) {
                out.put(type, vl);
            }
        }
        return Collections.unmodifiableMap(out);
    }

    private void corroborate(long nanos, Findings out) {
        EnumSet<CheckType> recent = EnumSet.noneOf(CheckType.class);
        double weight = 0.0;
        for (Map.Entry<CheckType, Long> e : lastFlag.entrySet()) {
            if (nanos - e.getValue() <= config.corroborationWindowNanos()) {
                recent.add(e.getKey());
                weight += e.getKey().strength().weight();
            }
        }
        if (recent.size() < config.corroborationMinChecks() || weight < config.corroborationMinWeight()) {
            return;
        }
        if (corroborated && nanos - lastCorroboration < config.corroborationCooldownNanos()) {
            return;
        }
        corroborated = true;
        lastCorroboration = nanos;
        out.corroboration = new Corroboration(player, Collections.unmodifiableSet(recent), weight, nanos);
    }
}
