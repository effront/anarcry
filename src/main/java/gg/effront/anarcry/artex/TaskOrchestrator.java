package gg.effront.anarcry.artex;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import gg.effront.anarcry.model.Finding;
import gg.effront.anarcry.scanner.ScanContext;
import gg.effront.anarcry.scanner.ScanEvent;
import gg.effront.anarcry.scanner.ScanRunner;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;

/**
 * Coordinates local AnarCry scans with remote ARTEX tasks. Thread-safe and
 * virtual-thread compatible -- all ARTEX network calls happen off the scan
 * thread via CompletableFuture.
 *
 * <p>
 * Lifecycle:
 *
 * <ol>
 * <li>{@link #startScan} creates an ARTEX task, wires a finding listener,
 * starts the local scan, seeds assets from crawler results, and starts the
 * ARTEX task.
 * <li>{@link #stopScan} stops both local and remote sides.
 * <li>{@link #pullArtexFindings} fetches findings from ARTEX and converts them
 * to AnarCry format.
 * <li>{@link #getSummary} returns combined local + remote statistics.
 * </ol>
 */
public class TaskOrchestrator {

    private static final int BATCH_SIZE = 20;
    private static final long FLUSH_INTERVAL_MS = 5_000;
    private final ArtexClientApi client;
    private final Consumer<String> log;

    /** Active tasks keyed by ARTEX taskId. */
    private final ConcurrentHashMap<String, TaskState> tasks = new ConcurrentHashMap<>();

    /**
     * Shared scheduler for periodic batch flushes. Daemon threads, single thread.
     */
    private final ScheduledExecutorService scheduler;

    /** Virtual-thread executor for async ARTEX calls. */
    private final ExecutorService asyncPool;

    // -- External callback hooks for GUI/TUI integration --------------------------

    /**
     * Optional external finding callback. When set, each local finding is also
     * forwarded to this consumer (in addition to being batched for ARTEX push).
     * Allows GUI/TUI to display findings in real time.
     */
    private volatile Consumer<Finding> externalFindingCb;

    /**
     * Optional external scan event callback. Forwarded to the internal ScanRunner
     * so GUI/TUI can display module progress.
     */
    private volatile Consumer<ScanEvent> externalEventCb;

    /** Optional callback invoked when the internal scan begins executing. */
    private volatile Runnable externalOnScanStart;

    /** Optional callback invoked when the internal scan finishes. */
    private volatile Runnable externalOnScanFinish;

    public TaskOrchestrator(ArtexClientApi client, Consumer<String> log) {
        this.client = client;
        this.log = log;
        this.scheduler = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "artex-flush");
            t.setDaemon(true);
            return t;
        });
        this.asyncPool = Executors.newThreadPerTaskExecutor(Thread.ofVirtual().name("artex-async-", 0).factory());
    }

    // -- External callback setters ------------------------------------------------

    /**
     * Sets an external finding callback that receives each local finding as it is
     * discovered. Must be called before {@link #startScan}.
     */
    public void setExternalFindingCallback(Consumer<Finding> cb) {
        this.externalFindingCb = cb;
    }

    /**
     * Sets an external scan event callback for module progress tracking. Must be
     * called before {@link #startScan}.
     */
    public void setExternalEventCallback(Consumer<ScanEvent> cb) {
        this.externalEventCb = cb;
    }

    /**
     * Sets an external callback invoked when the internal scan begins. Must be
     * called before {@link #startScan}.
     */
    public void setExternalOnScanStart(Runnable r) {
        this.externalOnScanStart = r;
    }

    /**
     * Sets an external callback invoked when the internal scan finishes. Must be
     * called before {@link #startScan}.
     */
    public void setExternalOnScanFinish(Runnable r) {
        this.externalOnScanFinish = r;
    }

    /**
     * Creates an ARTEX task, starts the local scan, wires up real-time finding
     * push, seeds assets from crawler/infra discovery, and starts the ARTEX task.
     *
     * @param ctx
     *            the scan context (target, modules, config)
     * @return the ARTEX task ID for monitoring
     * @throws Exception
     *             if ARTEX task creation fails
     */
    public String startScan(ScanContext ctx) throws Exception {
        // 1. Create ARTEX task (blocking -- must have taskId before proceeding)
        String taskName = "anarcry-" + ctx.host() + "-" + Instant.now().getEpochSecond();
        log.accept("[~] ARTEX: creating task for " + ctx.targetUrl());

        String taskId;
        try {
            taskId = client.createTask(taskName, "AnarCry scan of " + ctx.targetUrl(),
                    "Automated vulnerability assessment of " + ctx.host()).get(15, TimeUnit.SECONDS);
        } catch (Exception e) {
            log.accept("[!] ARTEX: failed to create task -- " + unwrapMessage(e));
            throw e;
        }
        log.accept("[+] ARTEX: task created -- " + taskId);

        // 2. Initialize task state
        TaskState state = new TaskState(taskId, ctx, Instant.now());
        tasks.put(taskId, state);

        // 3. Wire ScanRunner with finding listener that batches pushes to ARTEX
        ScanRunner runner = new ScanRunner(log, finding -> onLocalFinding(taskId, finding));
        state.runner = runner;

        // 3b. Wire external GUI/TUI callbacks on the internal ScanRunner
        if (externalEventCb != null) {
            runner.setOnScanEvent(externalEventCb);
        }
        if (externalOnScanStart != null) {
            runner.setOnScanStart(externalOnScanStart);
        }

        // 4. Schedule periodic batch flush
        state.flushHandle = scheduler.scheduleWithFixedDelay(() -> flushBatch(taskId), FLUSH_INTERVAL_MS,
                FLUSH_INTERVAL_MS, TimeUnit.MILLISECONDS);

        // 5. Start local scan (non-blocking -- ScanRunner.run() submits to its own
        // executor)
        log.accept("[~] ARTEX: starting local scan for task " + taskId);
        runner.setOnScanFinish(() -> {
            // Final flush when scan completes
            flushBatch(taskId);
            seedAssets(taskId, ctx);
            log.accept("[+] ARTEX: local scan finished for task " + taskId);
            if (externalOnScanFinish != null) {
                externalOnScanFinish.run();
            }
        });
        runner.run(ctx);

        // 6. Start ARTEX task (async -- don't block scan thread)
        runRemoteAsync(() -> client.startTask(taskId), "started", taskId);

        return taskId;
    }

    /**
     * Stops both the local scan and the remote ARTEX task.
     *
     * @param taskId
     *            the ARTEX task ID
     */
    public void stopScan(String taskId) {
        TaskState state = tasks.get(taskId);
        if (state == null) {
            log.accept("[!] ARTEX: unknown task " + taskId);
            return;
        }

        stopLocalScan(state, taskId);
        flushBatch(taskId);
        runRemoteAsync(() -> client.stopTask(taskId), "stopped", taskId);
        state.stopped.set(true);
    }

    private void stopLocalScan(TaskState state, String taskId) {
        if (state.runner != null) {
            state.runner.shutdown();
            log.accept("[+] ARTEX: local scan stopped for task " + taskId);
        }
        if (state.flushHandle != null) {
            state.flushHandle.cancel(false);
        }
    }

    /**
     * Pauses only the ARTEX remote side. Local scan continues running.
     */
    public void pauseArtex(String taskId) {
        runRemoteAsync(() -> client.pauseTask(taskId), "paused", taskId);
    }

    /**
     * Resumes a paused ARTEX remote task. Local scan is unaffected.
     */
    public void resumeArtex(String taskId) {
        runRemoteAsync(() -> client.resumeTask(taskId), "resumed", taskId);
    }

    private void runRemoteAsync(java.util.function.Supplier<CompletableFuture<Void>> action, String verb,
            String taskId) {
        CompletableFuture.runAsync(() -> {
            try {
                action.get().get(10, TimeUnit.SECONDS);
                log.accept("[+] ARTEX: remote task " + verb + " -- " + taskId);
            } catch (Exception e) {
                log.accept("[!] ARTEX: failed to " + verb + " remote task -- " + unwrapMessage(e));
            }
        }, asyncPool);
    }

    /**
     * Pulls findings from the ARTEX remote engine and converts them to AnarCry
     * Finding format (reverse sync).
     *
     * @param taskId
     *            the ARTEX task ID
     * @return list of AnarCry Findings from the remote engine
     */
    public List<Finding> pullArtexFindings(String taskId) {
        try {
            JsonArray remote = client.pullFindings(taskId).get(30, TimeUnit.SECONDS);
            List<Finding> converted = ArtexFindingConverter.convert(remote);
            log.accept("[+] ARTEX: pulled " + converted.size() + " finding(s) from task " + taskId);

            TaskState state = tasks.get(taskId);
            if (state != null) {
                state.artexFindingCount.set(converted.size());
            }
            return converted;
        } catch (Exception e) {
            log.accept("[!] ARTEX: failed to pull findings -- " + unwrapMessage(e));
            return List.of();
        }
    }

    /**
     * Returns combined local + remote scan statistics.
     *
     * @param taskId
     *            the ARTEX task ID
     * @return a ScanSummary with merged stats, or a zeroed summary if the task is
     *         unknown
     */
    public ScanSummary getSummary(String taskId) {
        TaskState state = tasks.get(taskId);
        if (state == null) {
            return new ScanSummary(0, 0, 0, "unknown", Duration.ZERO);
        }

        int localCount = state.localFindingCount.get();
        int artexCount = state.artexFindingCount.get();
        Duration elapsed = Duration.between(state.startTime, Instant.now());
        RemoteStatus remote = fetchRemoteStatus(taskId, artexCount, state.stopped.get());

        return new ScanSummary(localCount, remote.findingCount, remote.assetCount, remote.status, elapsed);
    }

    private RemoteStatus fetchRemoteStatus(String taskId, int fallbackFindingCount, boolean isStopped) {
        try {
            JsonObject remoteStatus = client.getTaskStatus(taskId).get(5, TimeUnit.SECONDS);
            String status = remoteStatus.has("status") ? remoteStatus.get("status").getAsString() : "running";
            int assetCount = remoteStatus.has("assetCount") ? remoteStatus.get("assetCount").getAsInt() : 0;
            int findingCount = remoteStatus.has("findingCount")
                    ? Math.max(fallbackFindingCount, remoteStatus.get("findingCount").getAsInt())
                    : fallbackFindingCount;
            return new RemoteStatus(status, assetCount, findingCount);
        } catch (Exception e) {
            log.accept("[~] ARTEX: could not fetch remote status -- " + unwrapMessage(e));
            return new RemoteStatus(isStopped ? "stopped" : "running", 0, fallbackFindingCount);
        }
    }

    private record RemoteStatus(String status, int assetCount, int findingCount) {
    }

    /**
     * Shuts down the orchestrator, cancelling all flush schedulers and stopping the
     * async pool. Active scans are NOT stopped -- call {@link #stopScan} first if
     * needed.
     */
    public void shutdown() {
        scheduler.shutdownNow();
        asyncPool.shutdownNow();
    }

    // -- Internal: finding batch push ------------------------------------------

    /** Called by ScanRunner's findingCb for each local finding. */
    private void onLocalFinding(String taskId, Finding finding) {
        TaskState state = tasks.get(taskId);
        if (state == null || state.stopped.get()) {
            return;
        }
        state.localFindingCount.incrementAndGet();
        state.pendingFindings.add(finding);

        // Forward to external GUI/TUI callback if set
        Consumer<Finding> extCb = externalFindingCb;
        if (extCb != null) {
            try {
                extCb.accept(finding);
            } catch (Exception ignored) {
                // External callback errors must not break the ARTEX pipeline
            }
        }

        // Flush immediately if batch is full
        if (state.pendingFindings.size() >= BATCH_SIZE) {
            flushBatch(taskId);
        }
    }

    /** Drains pending findings and pushes them to ARTEX as a batch. */
    private void flushBatch(String taskId) {
        TaskState state = tasks.get(taskId);
        if (state == null) {
            return;
        }

        List<Finding> batch = new ArrayList<>();
        Finding f;
        while ((f = state.pendingFindings.poll()) != null) {
            batch.add(f);
        }
        if (batch.isEmpty()) {
            return;
        }

        JsonArray arr = new JsonArray();
        for (Finding finding : batch) {
            arr.add(FindingDto.toJsonObject(finding));
        }

        // Push async -- don't block scan thread
        CompletableFuture.runAsync(() -> {
            try {
                client.pushFindings(taskId, arr).get(15, TimeUnit.SECONDS);
                log.accept("[~] ARTEX: pushed " + batch.size() + " finding(s) to task " + taskId);
            } catch (Exception e) {
                log.accept("[!] ARTEX: failed to push findings -- " + unwrapMessage(e));
                // Re-queue for retry on next flush
                state.pendingFindings.addAll(batch);
            }
        }, asyncPool);
    }

    /**
     * Seeds ARTEX task with discovered paths and parameters from the local scan.
     */
    private void seedAssets(String taskId, ScanContext ctx) {
        JsonArray assets = new JsonArray();

        for (String path : ctx.discoveredPaths().paths()) {
            JsonObject asset = new JsonObject();
            asset.addProperty("url", path);
            asset.addProperty("type", "path");
            assets.add(asset);
        }
        for (String param : ctx.discoveredPaths().parameters()) {
            JsonObject asset = new JsonObject();
            asset.addProperty("name", param);
            asset.addProperty("type", "parameter");
            assets.add(asset);
        }

        if (assets.isEmpty()) {
            return;
        }

        CompletableFuture.runAsync(() -> {
            try {
                client.pushAssets(taskId, assets).get(15, TimeUnit.SECONDS);
                log.accept("[+] ARTEX: seeded " + assets.size() + " asset(s) to task " + taskId);
            } catch (Exception e) {
                log.accept("[!] ARTEX: failed to push assets -- " + unwrapMessage(e));
            }
        }, asyncPool);
    }

    /** Unwraps nested exception messages for cleaner logging. */
    private static String unwrapMessage(Exception e) {
        Throwable cause = e.getCause();
        if (cause != null && cause.getMessage() != null) {
            return cause.getMessage();
        }
        return e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
    }

    // -- Internal state per task -----------------------------------------------

    private static class TaskState {
        final String taskId;
        final ScanContext ctx;
        final Instant startTime;
        final AtomicInteger localFindingCount = new AtomicInteger(0);
        final AtomicInteger artexFindingCount = new AtomicInteger(0);
        final AtomicBoolean stopped = new AtomicBoolean(false);
        final ConcurrentLinkedQueue<Finding> pendingFindings = new ConcurrentLinkedQueue<>();
        volatile ScanRunner runner;
        volatile java.util.concurrent.ScheduledFuture<?> flushHandle;

        TaskState(String taskId, ScanContext ctx, Instant startTime) {
            this.taskId = taskId;
            this.ctx = ctx;
            this.startTime = startTime;
        }
    }
}
