package gg.effront.anarcry.artex;

import java.time.Instant;

/**
 * Immutable snapshot of ARTEX gateway health at a point in time. Captured by
 * {@link ArtexStatusService} during periodic health checks.
 *
 * @param reachable
 *            true if the gateway responded to the health probe
 * @param latencyMs
 *            round-trip latency of the health check in milliseconds
 * @param serverVersion
 *            version string reported by the gateway, or empty if unavailable
 * @param activeTasks
 *            number of tasks currently active on the gateway
 * @param checkedAt
 *            instant when this snapshot was captured
 */
public record HealthSnapshot(boolean reachable, long latencyMs, String serverVersion, int activeTasks,
        Instant checkedAt) {

    /** Returns a snapshot representing an unreachable gateway. */
    public static HealthSnapshot unreachable() {
        return new HealthSnapshot(false, -1, "", 0, Instant.now());
    }

    /** Returns a snapshot representing a successful health check. */
    public static HealthSnapshot reachable(long latencyMs, String serverVersion, int activeTasks) {
        return new HealthSnapshot(true, latencyMs, serverVersion, activeTasks, Instant.now());
    }
}
