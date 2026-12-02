package gg.effront.anarcry.artex;

/**
 * Observer interface for ARTEX status updates. Implementations receive health
 * snapshots, SSE events, and MCP server state changes from
 * {@link ArtexStatusService}.
 *
 * <p>
 * Callbacks may fire from background threads -- GUI implementations must
 * dispatch to the appropriate UI thread (e.g. SwingUtilities.invokeLater for
 * Swing, gui.getGUIThread().invokeLater for Lanterna).
 */
public interface StatusListener {

    /** Called when a new health check result is available. */
    void onHealthUpdate(HealthSnapshot snapshot);

    /** Called when an SSE event is received from the ARTEX activity stream. */
    void onSseEvent(SseEvent event);

    /**
     * Called when a notable MCP server event occurs (session, execution, error).
     */
    void onMcpEvent(String description);
}
