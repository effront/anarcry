package gg.effront.anarcry.artex;

import gg.effront.anarcry.mcp.McpServer;
import gg.effront.anarcry.mcp.McpSessionManager;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;

/**
 * Background service that monitors ARTEX gateway health, aggregates SSE events,
 * and tracks MCP server status. Shared between GUI and TUI -- both register as
 * {@link StatusListener} observers.
 *
 * <p>
 * Thread-safe. Health state is kept in an {@link AtomicReference} and listeners
 * are stored in a {@link CopyOnWriteArrayList}. Polling runs on a single
 * virtual-thread-based {@link ScheduledExecutorService}.
 */
public final class ArtexStatusService {

    private final ArtexClientApi client;
    private final Consumer<String> log;
    private final List<StatusListener> listeners = new CopyOnWriteArrayList<>();
    private final AtomicReference<HealthSnapshot> lastHealth = new AtomicReference<>(HealthSnapshot.unreachable());

    // Polling
    private volatile ScheduledExecutorService poller;
    private volatile ScheduledFuture<?> pollFuture;

    // SSE
    private volatile SseActivityListener sseListener;
    private volatile boolean sseConnected;

    // MCP -- nullable references, set externally
    private volatile McpServer mcpServer;

    /**
     * Creates a status service backed by the given ARTEX client.
     *
     * @param client
     *            async ARTEX API client for health probes
     * @param log
     *            logging consumer
     */
    public ArtexStatusService(ArtexClientApi client, Consumer<String> log) {
        this.client = client;
        this.log = log;
    }

    // -- Observer management -----------------------------------------------------

    /** Registers a listener for status updates. */
    public void addListener(StatusListener listener) {
        listeners.add(listener);
    }

    /** Removes a previously registered listener. */
    public void removeListener(StatusListener listener) {
        listeners.remove(listener);
    }

    // -- Health polling -----------------------------------------------------------

    /**
     * Starts periodic health polling at the given interval. If polling is already
     * active, it is stopped and restarted with the new interval.
     *
     * @param interval
     *            time between health probes
     */
    public void startPolling(Duration interval) {
        stopPolling();
        poller = Executors.newSingleThreadScheduledExecutor(Thread.ofVirtual().name("artex-health-poll").factory());
        pollFuture = poller.scheduleAtFixedRate(this::pollHealth, 0, interval.toMillis(), TimeUnit.MILLISECONDS);
        log.accept("[~] ARTEX: health polling started (interval " + interval.toSeconds() + "s)");
    }

    /** Stops health polling. Safe to call even if not polling. */
    public void stopPolling() {
        ScheduledFuture<?> f = pollFuture;
        if (f != null) {
            f.cancel(false);
            pollFuture = null;
        }
        ScheduledExecutorService p = poller;
        if (p != null) {
            p.shutdownNow();
            poller = null;
        }
    }

    private void pollHealth() {
        long start = System.nanoTime();
        try {
            Boolean reachable = client.ping().join();
            long latencyMs = (System.nanoTime() - start) / 1_000_000;

            if (Boolean.TRUE.equals(reachable)) {
                // Attempt to retrieve active task count -- best effort
                int activeTasks = 0;
                String version = "";
                HealthSnapshot snapshot = HealthSnapshot.reachable(latencyMs, version, activeTasks);
                lastHealth.set(snapshot);
                notifyHealthUpdate(snapshot);
            } else {
                HealthSnapshot snapshot = HealthSnapshot.unreachable();
                lastHealth.set(snapshot);
                notifyHealthUpdate(snapshot);
            }
        } catch (Exception e) {
            HealthSnapshot snapshot = HealthSnapshot.unreachable();
            lastHealth.set(snapshot);
            notifyHealthUpdate(snapshot);
            log.accept("[!] ARTEX: health probe failed -- " + e.getMessage());
        }
    }

    // -- SSE connection -----------------------------------------------------------

    /**
     * Connects to the ARTEX SSE activity stream for the given task. If already
     * connected, the previous connection is stopped first.
     *
     * @param baseUrl
     *            ARTEX API base URL
     * @param taskId
     *            task to subscribe to
     * @param bearerToken
     *            authentication token
     */
    public void connectSse(String baseUrl, String taskId, String bearerToken) {
        disconnectSse();
        ActivityCallback callback = new StatusSseCallback();
        sseListener = new SseActivityListener(baseUrl, taskId, bearerToken, callback, log);
        sseListener.start();
        sseConnected = true;
        log.accept("[+] ARTEX: SSE feed connected for task " + taskId);
        notifyMcpEvent("SSE connected for task " + taskId);
    }

    /** Disconnects the SSE activity stream. Safe to call even if not connected. */
    public void disconnectSse() {
        SseActivityListener listener = sseListener;
        if (listener != null) {
            listener.stop();
            sseListener = null;
            sseConnected = false;
            log.accept("[~] ARTEX: SSE feed disconnected");
            notifyMcpEvent("SSE disconnected");
        }
    }

    /** Returns true if the SSE listener is currently connected and running. */
    public boolean isSseConnected() {
        SseActivityListener listener = sseListener;
        return listener != null && listener.isRunning();
    }

    // -- MCP server status --------------------------------------------------------

    /** Sets the MCP server reference for status tracking. */
    public void setMcpServer(McpServer server) {
        this.mcpServer = server;
    }

    /**
     * Returns a human-readable MCP status summary.
     *
     * @return status string such as "Running on :9900 [2 sessions, 1 exec]" or
     *         "Stopped"
     */
    public String getMcpStatus() {
        McpServer server = mcpServer;
        if (server == null) {
            return "Stopped";
        }
        int sessions = server.hasActiveSessions() ? 1 : 0;
        int execs = server.activeExecutions();
        return "Running on :" + server.port() + " [" + sessions + " sessions, " + execs + " exec]";
    }

    /** Returns true if the MCP server reference is set (server may be running). */
    public boolean isMcpRunning() {
        return mcpServer != null;
    }

    // -- Accessors ----------------------------------------------------------------

    /** Returns the most recent health snapshot. Never null. */
    public HealthSnapshot getLastHealth() {
        return lastHealth.get();
    }

    // -- Notification helpers -----------------------------------------------------

    private void notifyHealthUpdate(HealthSnapshot snapshot) {
        for (StatusListener listener : listeners) {
            try {
                listener.onHealthUpdate(snapshot);
            } catch (Exception e) {
                log.accept("[!] ARTEX: listener error on health update -- " + e.getMessage());
            }
        }
    }

    private void notifySseEvent(SseEvent event) {
        for (StatusListener listener : listeners) {
            try {
                listener.onSseEvent(event);
            } catch (Exception e) {
                log.accept("[!] ARTEX: listener error on SSE event -- " + e.getMessage());
            }
        }
    }

    private void notifyMcpEvent(String description) {
        for (StatusListener listener : listeners) {
            try {
                listener.onMcpEvent(description);
            } catch (Exception e) {
                log.accept("[!] ARTEX: listener error on MCP event -- " + e.getMessage());
            }
        }
    }

    /** Shuts down all background activities (polling, SSE). */
    public void shutdown() {
        stopPolling();
        disconnectSse();
        log.accept("[~] ARTEX: status service shut down");
    }

    // -- SSE callback adapter -----------------------------------------------------

    /**
     * Bridges SSE activity events into the StatusListener notification pipeline and
     * synthesizes SseEvent objects for the dashboard activity feed.
     */
    private final class StatusSseCallback implements ActivityCallback {

        @Override
        public void onIntent(String intentId, String status, String summary) {
            SseEvent event = new SseEvent("intent." + status, summary, intentId);
            notifySseEvent(event);
        }

        @Override
        public void onFinding(String findingId, String title, String severity) {
            String data = title + " [" + severity + "]";
            SseEvent event = new SseEvent("finding.created", data, findingId);
            notifySseEvent(event);
        }

        @Override
        public void onAsset(String assetType, String value) {
            String data = assetType + ": " + value;
            SseEvent event = new SseEvent("asset.created", data, "");
            notifySseEvent(event);
        }

        @Override
        public void onError(Exception e) {
            notifyMcpEvent("SSE error: " + e.getMessage());
        }

        @Override
        public void onReconnect(int attempt) {
            notifyMcpEvent("SSE reconnecting (attempt " + attempt + ")");
        }
    }
}
