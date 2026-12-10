package gg.effront.anarcry.report;

import gg.effront.anarcry.model.Finding;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

/**
 * One-call export utility that wraps {@link FusionReport} and
 * {@link SarifBuilder} for Markdown, JSON, and SARIF fusion output.
 *
 * <p>
 * Each method accepts two finding lists (local AnarCry and remote ARTEX),
 * builds the appropriate report, and writes it to the given output path.
 * </p>
 */
public final class FusionExporter {

    private FusionExporter() {
    }

    /**
     * Exports a Fusion Markdown report to the given file path.
     *
     * @param local
     *            AnarCry findings
     * @param remote
     *            ARTEX findings
     * @param target
     *            the scanned target URL
     * @param output
     *            destination file path
     * @throws IOException
     *             if writing fails
     */
    public static void exportMarkdown(List<Finding> local, List<Finding> remote, String target, Path output)
            throws IOException {
        FusionReport fusion = new FusionReport(local, remote, target);
        Files.createDirectories(output.getParent());
        Files.writeString(output, fusion.generateMarkdown());
    }

    /**
     * Exports a Fusion JSON report to the given file path.
     *
     * @param local
     *            AnarCry findings
     * @param remote
     *            ARTEX findings
     * @param target
     *            the scanned target URL
     * @param output
     *            destination file path
     * @throws IOException
     *             if writing fails
     */
    public static void exportJson(List<Finding> local, List<Finding> remote, String target, Path output)
            throws IOException {
        FusionReport fusion = new FusionReport(local, remote, target);
        Files.createDirectories(output.getParent());
        Files.writeString(output, fusion.generateJson());
    }

    /**
     * Exports a combined SARIF report with both AnarCry and ARTEX runs to the given
     * file path.
     *
     * @param local
     *            AnarCry findings
     * @param remote
     *            ARTEX findings
     * @param target
     *            the scanned target URL
     * @param output
     *            destination file path
     * @throws IOException
     *             if writing fails
     */
    public static void exportSarif(List<Finding> local, List<Finding> remote, String target, Path output)
            throws IOException {
        SarifBuilder builder = new SarifBuilder();
        if (!local.isEmpty()) {
            builder.addAnarCryRun(local, target);
        }
        // ARTEX run uses Finding-based input -- convert to the AnarCry run format
        // since the findings have already been converted to Finding records by
        // ArtexFindingConverter
        if (!remote.isEmpty()) {
            builder.addAnarCryRun(remote, target);
        }
        Files.createDirectories(output.getParent());
        Files.writeString(output, builder.build());
    }
}
