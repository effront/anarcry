package gg.effront.anarcry.artex;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import java.util.List;
import java.util.concurrent.CompletableFuture;

/**
 * Minimal contract for communicating with an ARTEX middleware gateway. The
 * concrete ArtexClient implementation is being built in parallel -- this
 * interface defines the methods TaskOrchestrator depends on.
 *
 * <p>
 * All methods that hit the network return CompletableFuture so the caller never
 * blocks the scan thread. Implementations must be thread-safe.
 */
public interface ArtexClientApi {

    // -- Task lifecycle ----------------------------------------------------------

    /**
     * Creates a new ARTEX task.
     *
     * @param name
     *            human-readable label (e.g. "anarcry-host-timestamp"), optional
     * @param description
     *            task description (e.g. target URL being scanned)
     * @param goal
     *            task goal (e.g. "Automated vulnerability assessment")
     * @return future resolving to the ARTEX task ID
     */
    CompletableFuture<String> createTask(String name, String description, String goal);

    /**
     * Configures scope for an existing task.
     *
     * @param taskId
     *            the ARTEX task ID
     * @param scopeConfig
     *            JSON object with scope configuration
     * @return future completing when the scope is accepted
     */
    CompletableFuture<Void> setScope(String taskId, JsonObject scopeConfig);

    /**
     * Starts a previously created task via the active-tasks endpoint.
     *
     * @param taskId
     *            the ARTEX task ID
     * @return future completing when the command is acknowledged
     */
    CompletableFuture<Void> startTask(String taskId);

    /**
     * Pauses a running task. The task can be resumed later via {@link #resumeTask}.
     *
     * @param taskId
     *            the ARTEX task ID
     * @return future completing when the command is acknowledged
     */
    CompletableFuture<Void> pauseTask(String taskId);

    /**
     * Resumes a previously paused task.
     *
     * @param taskId
     *            the ARTEX task ID
     * @return future completing when the command is acknowledged
     */
    CompletableFuture<Void> resumeTask(String taskId);

    /**
     * Stops a task permanently. No further work will be scheduled.
     *
     * @param taskId
     *            the ARTEX task ID
     * @return future completing when the command is acknowledged
     */
    CompletableFuture<Void> stopTask(String taskId);

    // -- Assets ------------------------------------------------------------------

    /**
     * Pushes discovered assets (URLs, paths, parameters) to an ARTEX task so the
     * remote engine can use them as seeds.
     *
     * @param taskId
     *            the ARTEX task ID
     * @param assets
     *            JSON array of asset objects ({@code [{"url":"...","type":"path"},
     *            ...]})
     * @return future completing when assets are accepted
     */
    CompletableFuture<Void> pushAssets(String taskId, JsonArray assets);

    // -- Findings ----------------------------------------------------------------

    /**
     * Pushes a batch of AnarCry findings to the ARTEX task.
     *
     * @param taskId
     *            the ARTEX task ID
     * @param findings
     *            JSON array of finding objects
     * @return future completing when findings are accepted
     */
    CompletableFuture<Void> pushFindings(String taskId, JsonArray findings);

    /**
     * Pulls all findings discovered by the ARTEX remote engine for the given task.
     *
     * @param taskId
     *            the ARTEX task ID
     * @return future resolving to a JSON array of ARTEX finding objects
     */
    CompletableFuture<JsonArray> pullFindings(String taskId);

    // -- Status ------------------------------------------------------------------

    /**
     * Retrieves the current status/summary of an ARTEX task.
     *
     * @param taskId
     *            the ARTEX task ID
     * @return future resolving to a status JSON object with at minimum:
     *         {@code status} (string), {@code findingCount} (int),
     *         {@code assetCount} (int)
     */
    CompletableFuture<JsonObject> getTaskStatus(String taskId);

    // -- Task listing ------------------------------------------------------------

    /**
     * Lists all tasks known to the ARTEX gateway.
     *
     * @return future resolving to a JSON object with "tasks" array and "active" id
     */
    CompletableFuture<JsonObject> listTasks();

    /**
     * Fetches recent activity for a task.
     *
     * @param taskId
     *            the ARTEX task ID
     * @param limit
     *            max items to return
     * @return future resolving to a JSON object with "items" array and "cursor"
     */
    CompletableFuture<JsonObject> getTaskActivity(String taskId, int limit);

    // -- Health ------------------------------------------------------------------

    /**
     * Pings the ARTEX gateway to verify connectivity.
     *
     * @return future resolving to true if the gateway is reachable
     */
    CompletableFuture<Boolean> ping();

    /**
     * Returns the list of vulnerability classes supported by the remote ARTEX
     * engine.
     *
     * @return future resolving to a list of vulnclass identifiers
     */
    CompletableFuture<List<String>> supportedVulnClasses();
}
