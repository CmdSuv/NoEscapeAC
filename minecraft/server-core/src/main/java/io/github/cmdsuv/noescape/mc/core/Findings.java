package io.github.cmdsuv.noescape.mc.core;

import java.util.ArrayList;
import java.util.List;

/** Results collected under a player's lock and dispatched to the sink after the lock is released. */
final class Findings {

    final List<Violation> violations = new ArrayList<>(2);
    Corroboration corroboration;

    boolean isEmpty() {
        return violations.isEmpty() && corroboration == null;
    }
}
