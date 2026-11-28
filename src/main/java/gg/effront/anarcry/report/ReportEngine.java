package gg.effront.anarcry.report;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import gg.effront.anarcry.Version;
import gg.effront.anarcry.exploit.ExploitStatus;
import gg.effront.anarcry.exploit.ValidatedFinding;
import gg.effront.anarcry.model.Finding;
import gg.effront.anarcry.model.KnowledgeBase;
import gg.effront.anarcry.model.KnowledgeEntry;
import gg.effront.anarcry.model.Severity;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

public class ReportEngine {

    private static final DateTimeFormatter FMT = DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss");
    private static final Gson GSON = new GsonBuilder().setPrettyPrinting().create();
    private static final List<Severity> ORDER = List.of(Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW,
            Severity.INFO);
    public static final Path REPORTS_DIR = Path.of(System.getProperty("user.home"), ".anarcry", "reports");

    public String export(List<Finding> findings, String targetUrl) throws IOException {
        return export(findings, targetUrl, List.of(), List.of());
    }

    public String export(List<Finding> findings, String targetUrl, List<String> testedModules, List<String> testedClean)
            throws IOException {
        String timestamp = LocalDateTime.now().format(FMT);
        String base = "anarcry-report-" + timestamp;

        List<Finding> sorted = findings.stream().sorted(Comparator.comparingInt(f -> ORDER.indexOf(f.severity())))
                .toList();

        Files.createDirectories(REPORTS_DIR);
        Path mdPath = REPORTS_DIR.resolve(base + ".md");
        Path jsonPath = REPORTS_DIR.resolve(base + ".json");

        Files.writeString(mdPath, buildMarkdown(sorted, targetUrl, timestamp, testedModules, testedClean));
        Files.writeString(jsonPath, toJson(sorted));

        return mdPath.toString();
    }

    public String toJson(List<Finding> findings) {
        List<Finding> sorted = findings.stream().sorted(Comparator.comparingInt(f -> ORDER.indexOf(f.severity())))
                .toList();
        return GSON.toJson(sorted);
    }

    // -------------------------------------------------------------------------
    // Structured JSON report -- full metadata for headless/CLI output
    // -------------------------------------------------------------------------

    /**
     * Returns a structured JSON string with scan metadata, severity breakdown, and
     * all findings. Suitable for stdout in headless mode or for piping into other
     * tools.
     */
    public String generateJsonString(List<Finding> findings, String targetUrl) {
        List<Finding> sorted = findings.stream().sorted(Comparator.comparingInt(f -> ORDER.indexOf(f.severity())))
                .toList();

        Map<String, Object> report = new LinkedHashMap<>();
        report.put("scanDate", Instant.now().toString());
        report.put("targetUrl", targetUrl);
        report.put("totalFindings", sorted.size());

        Map<String, Long> bySeverity = new LinkedHashMap<>();
        for (Severity s : ORDER) {
            long count = sorted.stream().filter(f -> f.severity() == s).count();
            bySeverity.put(s.name(), count);
        }
        report.put("bySeverity", bySeverity);

        List<Map<String, Object>> findingsList = new ArrayList<>();
        for (Finding f : sorted) {
            Map<String, Object> entry = new LinkedHashMap<>();
            entry.put("module", f.module());
            entry.put("endpoint", f.endpoint());
            entry.put("title", f.title());
            entry.put("severity", f.severity().name());
            entry.put("evidence", f.evidence());
            entry.put("impact", f.impact());
            entry.put("reproduction", f.reproduction());
            entry.put("recommendation", f.recommendation());
            entry.put("cweId", f.cweId());
            entry.put("cvssScore", f.cvssScore());
            entry.put("cvssVector", f.cvssVector());
            findingsList.add(entry);
        }
        report.put("findings", findingsList);

        return GSON.toJson(report);
    }

    /**
     * Writes the structured JSON report to the reports directory and returns the
     * file path. The file includes scan metadata, severity breakdown, and all
     * findings sorted by severity.
     */
    public String generateJson(List<Finding> findings, String targetUrl) throws IOException {
        String json = generateJsonString(findings, targetUrl);
        String timestamp = LocalDateTime.now().format(FMT);
        Files.createDirectories(REPORTS_DIR);
        Path path = REPORTS_DIR.resolve("anarcry-report-" + timestamp + ".json");
        Files.writeString(path, json);
        return path.toString();
    }

    private String buildMarkdown(List<Finding> findings, String targetUrl, String timestamp, List<String> testedModules,
            List<String> testedClean) {
        StringBuilder sb = new StringBuilder();
        sb.append("# AnarCry Report\n\n");
        sb.append("**Target:** ").append(targetUrl).append("  \n");
        sb.append("**Date:** ").append(timestamp).append("  \n");
        sb.append("**Total findings:** ").append(findings.size()).append("  \n");
        sb.append("**Modules tested:** ").append(testedModules.size()).append("  \n");
        sb.append("**Modules clean:** ").append(testedClean.size()).append("\n\n");

        sb.append("## Summary\n\n");
        for (Severity s : ORDER) {
            long count = findings.stream().filter(f -> f.severity() == s).count();
            if (count > 0) {
                sb.append("- **").append(s).append("**: ").append(count).append("\n");
            }
        }
        sb.append("\n");

        sb.append("## Findings\n\n");
        sb.append("| Severity | CVSS | CWE | Module | Endpoint | Title | Evidence | Recommendation |\n");
        sb.append("|----------|------|-----|--------|----------|-------|----------|----------------|\n");
        for (Finding f : findings) {
            sb.append("| ").append(f.severity()).append(" | ").append(f.cvssScore()).append(" | ")
                    .append(escape(f.cweId())).append(" | ").append(escape(f.module())).append(" | ")
                    .append(escape(f.endpoint())).append(" | ").append(escape(f.title())).append(" | ")
                    .append(escape(f.evidence())).append(" | ").append(escape(f.recommendation())).append(" |\n");
        }
        sb.append("\n");

        buildRootCauseSection(sb, findings);

        if (!testedClean.isEmpty()) {
            buildNegativeCompanions(sb, testedClean);
        }

        return sb.toString();
    }

    // -------------------------------------------------------------------------
    // Root cause grouping -- groups findings by module (shared vulnerability class)
    // and generates unified analysis with one remediation per root cause.
    // -------------------------------------------------------------------------

    private void buildRootCauseSection(StringBuilder sb, List<Finding> findings) {
        sb.append("## Root Cause Analysis\n\n");

        Map<String, List<Finding>> byModule = groupByRootCause(findings);

        Severity worstOverall = findings.stream().map(Finding::severity)
                .min(Comparator.comparingInt(s -> ORDER.indexOf(s))).orElse(Severity.INFO);
        Finding anchor = findings.stream().min(Comparator.comparingInt(f -> ORDER.indexOf(f.severity()))).orElse(null);

        if (anchor != null) {
            sb.append("**Severity anchor:** ").append(anchor.title()).append(" on `").append(anchor.endpoint())
                    .append("` (").append(anchor.severity()).append(", CVSS ").append(anchor.cvssScore())
                    .append(")  \n\n");
        }

        int rootCauseIdx = 1;
        for (var entry : byModule.entrySet()) {
            String module = entry.getKey();
            List<Finding> group = entry.getValue();
            Finding rep = group.getFirst();
            KnowledgeEntry kbEntry = resolveKb(module);

            sb.append("### Root Cause ").append(rootCauseIdx++).append(" -- ").append(module).append(" (")
                    .append(group.size()).append(" finding");
            if (group.size() != 1) {
                sb.append("s");
            }
            sb.append(")\n\n");

            String rootCauseDesc = kbEntry != null ? kbEntry.summary() : rep.impact();
            sb.append("**Root cause:** ").append(rootCauseDesc).append("  \n");
            sb.append("**CWE:** ").append(rep.cweId()).append(" -- ").append(rep.cweTitle()).append("  \n");
            sb.append("**CVSS v3.1:** ").append(rep.cvssScore()).append(" (").append(rep.cvssVector())
                    .append(")  \n\n");

            if (group.size() == 1) {
                sb.append("**Endpoint:** `").append(rep.endpoint()).append("`  \n");
                sb.append("**Evidence:** ").append(rep.evidence()).append("  \n");
            } else {
                sb.append("**Affected endpoints (").append(group.size()).append("):**\n\n");
                sb.append("| # | Endpoint | Title | Severity | Evidence |\n");
                sb.append("|---|----------|-------|----------|----------|\n");
                int idx = 1;
                for (Finding f : group) {
                    sb.append("| ").append(idx++).append(" | `").append(escape(f.endpoint())).append("` | ")
                            .append(escape(f.title())).append(" | ").append(f.severity()).append(" | ")
                            .append(escape(f.evidence())).append(" |\n");
                }
                sb.append("\n");
            }

            sb.append("**Impact:** ").append(kbEntry != null ? kbEntry.impact() : rep.impact()).append("  \n\n");

            sb.append("**Reproduction:**\n```\n").append(rep.reproduction()).append("\n```\n\n");

            sb.append("**Unified remediation:** ")
                    .append(kbEntry != null ? kbEntry.recommendation() : rep.recommendation());
            if (group.size() > 1) {
                sb.append(" Apply this fix across all ").append(group.size())
                        .append(" affected endpoints -- the root cause is shared.");
            }
            sb.append("  \n");

            appendCves(sb, module);
            sb.append("\n---\n\n");
        }

        if (byModule.size() > 1) {
            buildCorrelationNotes(sb, byModule, worstOverall);
        }
    }

    // -------------------------------------------------------------------------
    // Cross-finding correlation -- notes on how findings chain together
    // -------------------------------------------------------------------------

    private void buildCorrelationNotes(StringBuilder sb, Map<String, List<Finding>> byModule, Severity worst) {
        sb.append("### Cross-Finding Correlation\n\n");

        List<String> chains = new ArrayList<>();

        boolean hasIdor = byModule.containsKey("IDOR");
        boolean hasAuth = byModule.containsKey("JWT") || byModule.containsKey("OAuth");
        boolean hasSsrf = byModule.containsKey("SSRF");
        boolean hasXss = byModule.containsKey("XSS");
        boolean hasSqli = byModule.containsKey("SQLi");
        boolean hasOpenRedirect = byModule.containsKey("OpenRedirect");
        boolean hasCors = byModule.containsKey("CORS");
        boolean hasSsti = byModule.containsKey("SSTI");
        boolean hasSmuggling = byModule.containsKey("ReqSmuggling");
        boolean hasCachePoisoning = byModule.containsKey("CachePoisoning");
        boolean hasCrlf = byModule.containsKey("CRLF");

        if (hasIdor && hasAuth) {
            chains.add("IDOR + auth weakness: broken authentication compounds with IDOR "
                    + "to enable full cross-account access without valid credentials");
        }
        if (hasSsrf && hasIdor) {
            chains.add("SSRF + IDOR: server-side request forgery can be chained with "
                    + "IDOR to access internal resources scoped to other users");
        }
        if (hasXss && hasCors) {
            chains.add("XSS + CORS misconfiguration: reflected XSS from an allowed "
                    + "origin can exfiltrate data cross-origin via the permissive CORS policy");
        }
        if (hasOpenRedirect && hasAuth) {
            chains.add("Open Redirect + OAuth/JWT: redirect bypass can steal authorization "
                    + "codes or tokens during OAuth flows");
        }
        if (hasSqli && hasIdor) {
            chains.add("SQLi + IDOR: SQL injection can escalate an IDOR from read to "
                    + "write, enabling data modification across accounts");
        }
        if (hasSsti) {
            chains.add("SSTI with RCE: server-side template injection with confirmed "
                    + "code execution -- this alone is full server compromise");
        }
        if (hasSmuggling && hasCachePoisoning) {
            chains.add("Request Smuggling + Cache Poisoning: smuggling can poison "
                    + "the cache for all users, turning a single request into mass exploitation");
        }
        if (hasCrlf && hasCachePoisoning) {
            chains.add("CRLF + Cache Poisoning: header injection can poison cached "
                    + "responses with injected headers or XSS payloads");
        }
        if (hasSmuggling && hasXss) {
            chains.add("Request Smuggling + XSS: smuggled requests can inject XSS "
                    + "payloads into other users' responses (stored XSS via smuggling)");
        }

        if (chains.isEmpty()) {
            sb.append("No direct attack chains identified between the finding groups. "
                    + "Each root cause should be remediated independently.\n\n");
        } else {
            sb.append("The following attack chains are possible by combining findings:\n\n");
            for (String chain : chains) {
                sb.append("- ").append(chain).append("\n");
            }
            sb.append("\n");
        }
    }

    // -------------------------------------------------------------------------
    // Negative companions -- modules that tested clean
    // -------------------------------------------------------------------------

    private void buildNegativeCompanions(StringBuilder sb, List<String> testedClean) {
        sb.append("## Tested and Secure\n\n");
        sb.append("The following modules were executed against the target and found ")
                .append("**no vulnerabilities**. This does not guarantee absence of issues, ")
                .append("but confirms that standard detection techniques for these classes ")
                .append("did not trigger.\n\n");
        sb.append("| Module | Vulnerability Class | Status |\n");
        sb.append("|--------|--------------------|---------|\n");
        KnowledgeBase kb = KnowledgeBase.getInstance();
        for (String moduleId : testedClean) {
            String vulnClass = kb.byModule(moduleId).map(KnowledgeEntry::title).orElse(moduleId);
            sb.append("| ").append(moduleId).append(" | ").append(escape(vulnClass)).append(" | Clean |\n");
        }
        sb.append("\n");
    }

    // -------------------------------------------------------------------------
    // HackerOne export
    // -------------------------------------------------------------------------

    public String exportH1(List<Finding> findings, String targetUrl, String programName) throws IOException {
        return exportH1(findings, targetUrl, programName, List.of(), List.of());
    }

    public String exportH1(List<Finding> findings, String targetUrl, String programName, List<String> testedModules,
            List<String> testedClean) throws IOException {
        String date = LocalDate.now().toString();
        KnowledgeBase kb = KnowledgeBase.getInstance();
        StringBuilder sb = new StringBuilder();

        Map<String, List<Finding>> rootCauses = groupByRootCause(findings);

        for (var entry : rootCauses.entrySet()) {
            String module = entry.getKey();
            List<Finding> group = entry.getValue();
            Finding rep = group.getFirst();
            KnowledgeEntry kbEntry = resolveKb(module);
            String kbSummary = kbEntry != null ? kbEntry.summary() : rep.impact();
            String kbDescription = kbEntry != null ? kbEntry.description() : "";
            String kbImpact = kbEntry != null ? kbEntry.impact() : rep.impact();
            String kbRecommendation = kbEntry != null ? kbEntry.recommendation() : rep.recommendation();

            if (group.size() == 1) {
                sb.append("# [").append(rep.severity()).append("] ").append(rep.title()).append("\n\n");
            } else {
                sb.append("# [").append(rep.severity()).append("] ").append(module).append(": ").append(group.size())
                        .append(" findings, one root cause\n\n");
            }
            sb.append("**Program:** ").append(programName).append("\n");
            sb.append("**Asset:** ").append(targetUrl).append("\n");
            sb.append("**Severity:** ").append(h1SeverityLabel(rep)).append(" (CVSS ")
                    .append(String.format("%.1f", rep.cvssScore())).append(" -- ").append(rep.cvssVector())
                    .append(")\n");
            sb.append("**Weakness:** ").append(rep.cweId()).append(" -- ").append(rep.cweTitle()).append("\n\n");

            sb.append("## Summary\n\n");
            sb.append(kbSummary).append("\n\n");

            sb.append("## Description\n\n");
            sb.append(kbDescription).append("\n\n");

            sb.append("### Observed Evidence\n\n");
            if (group.size() == 1) {
                sb.append("**Endpoint:** `").append(rep.endpoint()).append("`\n\n");
                sb.append("```\n").append(safe(rep.evidence())).append("\n```\n\n");
            } else {
                for (int i = 0; i < group.size(); i++) {
                    Finding f = group.get(i);
                    sb.append("**Finding ").append(i + 1).append("** -- `").append(f.endpoint()).append("`  \n");
                    sb.append(f.title()).append("\n");
                    sb.append("```\n").append(safe(f.evidence())).append("\n```\n\n");
                }
                sb.append("**Root cause:** One shared vulnerability class (").append(rep.cweId()).append(") across ")
                        .append(group.size()).append(" endpoints. A single fix addresses all findings.\n\n");
            }

            sb.append("## Steps to Reproduce\n\n");
            sb.append("1. Navigate to the target asset: `").append(targetUrl).append("`\n");
            String[] reproLines = safe(rep.reproduction()).split("\n");
            int step = 2;
            for (String line : reproLines) {
                String trimmed = line.trim();
                if (!trimmed.isBlank()) {
                    sb.append(step++).append(". ").append(trimmed).append("\n");
                }
            }
            sb.append("\n");

            sb.append("## Impact\n\n");
            sb.append(kbImpact).append("\n\n");
            if (group.size() == 1) {
                sb.append("**Affected endpoint:** `").append(rep.endpoint()).append("`\n\n");
            } else {
                sb.append("**Affected endpoints:** ")
                        .append(group.stream().map(f -> "`" + f.endpoint() + "`").collect(Collectors.joining(", ")))
                        .append("\n\n");
            }

            sb.append("## Mitigation\n\n");
            sb.append(kbRecommendation).append("\n\n");

            appendCvesH1(sb, module);

            sb.append("## Supporting Material\n\n");
            sb.append("- Scanner: AnarCry\n");
            sb.append("- Date: ").append(date).append("\n");
            sb.append("- Module: ").append(module).append("\n\n");

            sb.append("---\n\n");
        }

        if (!testedClean.isEmpty()) {
            sb.append("# Negative Companion -- Tested and Secure\n\n");
            sb.append("The following vulnerability classes were tested ")
                    .append("against the target and produced no findings:\n\n");
            for (String clean : testedClean) {
                String vulnClass = kb.byModule(clean).map(KnowledgeEntry::title).orElse(clean);
                sb.append("- **").append(clean).append("** -- ").append(vulnClass).append("\n");
            }
            sb.append("\n");
        }

        String markdown = sb.toString();
        String timestamp = LocalDateTime.now().format(FMT);
        Files.createDirectories(REPORTS_DIR);
        Path path = REPORTS_DIR.resolve("h1-report-" + timestamp + ".md");
        Files.writeString(path, markdown);
        return path.toString();
    }

    private String h1SeverityLabel(Finding f) {
        return switch (f.severity()) {
            case CRITICAL -> "Critical";
            case HIGH -> "High";
            case MEDIUM -> "Medium";
            case LOW -> "Low";
            case INFO -> "Informational";
        };
    }

    // -------------------------------------------------------------------------
    // Bugcrowd export
    // -------------------------------------------------------------------------

    public String exportBugcrowd(List<Finding> findings, String targetUrl) throws IOException {
        return exportBugcrowd(findings, targetUrl, List.of(), List.of());
    }

    public String exportBugcrowd(List<Finding> findings, String targetUrl, List<String> testedModules,
            List<String> testedClean) throws IOException {
        KnowledgeBase kb = KnowledgeBase.getInstance();
        StringBuilder sb = new StringBuilder();

        Map<String, List<Finding>> rootCauses = groupByRootCause(findings);

        for (var entry : rootCauses.entrySet()) {
            String module = entry.getKey();
            List<Finding> group = entry.getValue();
            Finding rep = group.getFirst();
            KnowledgeEntry kbEntry = resolveKb(module);
            String vrt = kbEntry != null ? kbEntry.vrtId() : "other";
            String kbSummary = kbEntry != null ? kbEntry.summary() : rep.impact();
            String kbImpact = kbEntry != null ? kbEntry.impact() : rep.impact();
            String kbRecommendation = kbEntry != null ? kbEntry.recommendation() : rep.recommendation();

            if (group.size() == 1) {
                sb.append("## ").append(rep.title()).append("\n\n");
            } else {
                sb.append("## ").append(module).append(": ").append(group.size())
                        .append(" findings, one root cause\n\n");
            }
            sb.append("**Classification (VRT):** `").append(vrt).append("`\n");
            sb.append("**Severity:** ").append(rep.severity()).append(" (CVSS ")
                    .append(String.format("%.1f", rep.cvssScore())).append(")\n");
            sb.append("**Weakness:** ").append(rep.cweId()).append(" -- ").append(rep.cweTitle()).append("\n");
            if (group.size() == 1) {
                sb.append("**Endpoint:** `").append(rep.endpoint()).append("`\n\n");
            } else {
                sb.append("**Endpoints:** ")
                        .append(group.stream().map(f -> "`" + f.endpoint() + "`").collect(Collectors.joining(", ")))
                        .append("\n\n");
            }

            sb.append("### Summary\n\n");
            sb.append(kbSummary).append("\n\n");

            sb.append("### Proof of Concept\n\n");
            if (group.size() == 1) {
                sb.append("**Evidence:**\n");
                sb.append("```\n").append(safe(rep.evidence())).append("\n```\n\n");
            } else {
                for (int i = 0; i < group.size(); i++) {
                    Finding f = group.get(i);
                    sb.append("**Finding ").append(i + 1).append("** -- `").append(f.endpoint()).append("`\n");
                    sb.append("```\n").append(safe(f.evidence())).append("\n```\n\n");
                }
            }
            sb.append("**Reproduction:**\n");
            sb.append("```\n").append(safe(rep.reproduction())).append("\n```\n\n");

            sb.append("### Replication Steps\n\n");
            String[] steps = safe(rep.reproduction()).split("\n");
            int idx = 1;
            for (String line : steps) {
                String trimmed = line.trim();
                if (!trimmed.isBlank()) {
                    sb.append(idx++).append(". ").append(trimmed).append("\n");
                }
            }
            sb.append("\n");

            sb.append("### Impact\n\n");
            sb.append(kbImpact).append("\n\n");

            sb.append("### Remediation\n\n");
            sb.append(kbRecommendation);
            if (group.size() > 1) {
                sb.append(" Apply this fix across all ").append(group.size())
                        .append(" affected endpoints -- the root cause is shared.");
            }
            sb.append("\n\n");

            appendCves(sb, module);

            sb.append("---\n\n");
        }

        if (!testedClean.isEmpty()) {
            sb.append("## Tested and Secure\n\n");
            for (String clean : testedClean) {
                String vulnClass = kb.byModule(clean).map(KnowledgeEntry::title).orElse(clean);
                sb.append("- **").append(clean).append("** -- ").append(vulnClass).append(": no findings\n");
            }
            sb.append("\n");
        }

        String markdown = sb.toString();
        String timestamp = LocalDateTime.now().format(FMT);
        Files.createDirectories(REPORTS_DIR);
        Path path = REPORTS_DIR.resolve("bugcrowd-report-" + timestamp + ".md");
        Files.writeString(path, markdown);
        return path.toString();
    }

    // -------------------------------------------------------------------------
    // SARIF v2.1.0 export -- CI/CD integration (GitHub Code Scanning, GitLab SAST)
    // -------------------------------------------------------------------------

    public String exportSarif(List<Finding> findings, String targetUrl) throws IOException {
        return exportSarif(findings, targetUrl, List.of(), List.of());
    }

    public String exportSarif(List<Finding> findings, String targetUrl, List<String> testedModules,
            List<String> testedClean) throws IOException {
        List<Finding> sorted = findings.stream().sorted(Comparator.comparingInt(f -> ORDER.indexOf(f.severity())))
                .toList();

        // Build top-level SARIF structure
        Map<String, Object> sarif = new LinkedHashMap<>();
        sarif.put("$schema",
                "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/main/sarif-2.1/schema/sarif-schema-2.1.0.json");
        sarif.put("version", "2.1.0");

        // Build the single run
        Map<String, Object> run = new LinkedHashMap<>();

        // Tool descriptor
        Map<String, Object> driver = new LinkedHashMap<>();
        driver.put("name", "AnarCry");
        driver.put("version", Version.get());
        driver.put("informationUri", "https://github.com/effront/anarcry");

        // Rules -- one per unique module
        Map<String, List<Finding>> byModule = groupByRootCause(sorted);
        List<Map<String, Object>> rules = new ArrayList<>();
        int ruleIndex = 0;
        Map<String, Integer> ruleIndexMap = new LinkedHashMap<>();

        for (var entry : byModule.entrySet()) {
            String module = entry.getKey();
            Finding rep = entry.getValue().getFirst();
            KnowledgeEntry kbEntry = resolveKb(module);

            Map<String, Object> rule = new LinkedHashMap<>();
            rule.put("id", module);
            rule.put("shortDescription", Map.of("text", rep.title()));

            String fullDesc = kbEntry != null && kbEntry.description() != null && !kbEntry.description().isBlank()
                    ? kbEntry.description()
                    : rep.impact();
            rule.put("fullDescription", Map.of("text", safe(fullDesc)));

            String helpText = kbEntry != null && kbEntry.recommendation() != null && !kbEntry.recommendation().isBlank()
                    ? kbEntry.recommendation()
                    : rep.recommendation();
            rule.put("help", Map.of("text", safe(helpText)));

            Map<String, Object> ruleProps = new LinkedHashMap<>();
            List<String> tags = new ArrayList<>();
            tags.add(rep.cweId());
            if (kbEntry != null && kbEntry.cweTitle() != null) {
                tags.add(kbEntry.cweTitle());
            }
            ruleProps.put("tags", tags);
            ruleProps.put("precision", "medium");
            rule.put("properties", ruleProps);

            rules.add(rule);
            ruleIndexMap.put(module, ruleIndex++);
        }
        driver.put("rules", rules);
        run.put("tool", Map.of("driver", driver));

        // Results -- one per finding
        List<Map<String, Object>> results = new ArrayList<>();
        for (Finding f : sorted) {
            Map<String, Object> result = new LinkedHashMap<>();
            result.put("ruleId", f.module());
            Integer ri = ruleIndexMap.get(f.module());
            if (ri != null) {
                result.put("ruleIndex", ri);
            }
            result.put("level", sarifLevel(f.severity()));
            result.put("message", Map.of("text", f.title() + " -- " + safe(f.evidence())));

            // Location
            Map<String, Object> artifactLocation = new LinkedHashMap<>();
            artifactLocation.put("uri", f.endpoint());
            Map<String, Object> physicalLocation = Map.of("artifactLocation", artifactLocation);
            result.put("locations", List.of(Map.of("physicalLocation", physicalLocation)));

            // Custom properties
            Map<String, Object> resultProps = new LinkedHashMap<>();
            resultProps.put("cvssScore", f.cvssScore());
            resultProps.put("cvssVector", safe(f.cvssVector()));
            resultProps.put("severity", f.severity().name());
            resultProps.put("impact", safe(f.impact()));
            resultProps.put("reproduction", safe(f.reproduction()));
            resultProps.put("cweId", f.cweId());
            result.put("properties", resultProps);

            results.add(result);
        }
        run.put("results", results);

        // Invocation with target
        Map<String, Object> invocation = new LinkedHashMap<>();
        invocation.put("executionSuccessful", true);
        invocation.put("commandLine", "anarcry --target " + targetUrl);
        run.put("invocations", List.of(invocation));

        sarif.put("runs", List.of(run));

        // Write file
        String json = GSON.toJson(sarif);
        String timestamp = LocalDateTime.now().format(FMT);
        Files.createDirectories(REPORTS_DIR);
        Path path = REPORTS_DIR.resolve("sarif-report-" + timestamp + ".sarif.json");
        Files.writeString(path, json);
        return path.toString();
    }

    private static String sarifLevel(Severity severity) {
        return switch (severity) {
            case CRITICAL, HIGH -> "error";
            case MEDIUM -> "warning";
            case LOW, INFO -> "note";
        };
    }

    // -------------------------------------------------------------------------
    // Unified platform export
    // -------------------------------------------------------------------------

    public String exportPlatform(List<Finding> findings, String targetUrl, String platform, String programName)
            throws IOException {
        return exportPlatform(findings, targetUrl, platform, programName, List.of(), List.of());
    }

    public String exportPlatform(List<Finding> findings, String targetUrl, String platform, String programName,
            List<String> testedModules, List<String> testedClean) throws IOException {
        return switch (platform.toLowerCase()) {
            case "h1" -> exportH1(findings, targetUrl, programName, testedModules, testedClean);
            case "bugcrowd" -> exportBugcrowd(findings, targetUrl, testedModules, testedClean);
            case "sarif" -> exportSarif(findings, targetUrl, testedModules, testedClean);
            default -> throw new IllegalArgumentException(
                    "Unknown platform: " + platform + ". Use 'h1', 'bugcrowd', or 'sarif'.");
        };
    }

    // -------------------------------------------------------------------------
    // Validated finding export (post-exploitation)
    // -------------------------------------------------------------------------

    public String exportValidated(List<ValidatedFinding> validated, String targetUrl) throws IOException {
        return exportValidated(validated, targetUrl, List.of(), List.of());
    }

    public String exportValidated(List<ValidatedFinding> validated, String targetUrl, List<String> testedModules,
            List<String> testedClean) throws IOException {
        List<Finding> origFindings = validated.stream().map(ValidatedFinding::original).toList();
        String basePath = export(origFindings, targetUrl, testedModules, testedClean);

        String timestamp = LocalDateTime.now().format(FMT);
        String base = "anarcry-exploit-" + timestamp;
        Files.createDirectories(REPORTS_DIR);
        Path mdPath = REPORTS_DIR.resolve(base + ".md");

        StringBuilder sb = new StringBuilder();
        sb.append("# AnarCry Exploitation Report\n\n");
        sb.append("**Target:** ").append(targetUrl).append("  \n");
        sb.append("**Date:** ").append(timestamp).append("  \n");
        sb.append("**Findings validated:** ").append(validated.size()).append("  \n");

        long confirmed = validated.stream().filter(vf -> vf.result().status() == ExploitStatus.CONFIRMED).count();
        long fp = validated.stream().filter(vf -> vf.result().status() == ExploitStatus.FALSE_POSITIVE).count();
        long manual = validated.stream().filter(vf -> vf.result().status() == ExploitStatus.NEEDS_MANUAL).count();
        long errors = validated.stream().filter(vf -> vf.result().status() == ExploitStatus.ERROR).count();

        sb.append("**Confirmed:** ").append(confirmed).append("  \n");
        sb.append("**False positives:** ").append(fp).append("  \n");
        sb.append("**Needs manual:** ").append(manual).append("  \n");
        sb.append("**Errors:** ").append(errors).append("\n\n");

        sb.append("## Validated Findings\n\n");
        sb.append("| Status | Confidence | Severity | Module | Title | PoC |\n");
        sb.append("|--------|------------|----------|--------|-------|-----|\n");
        for (ValidatedFinding vf : validated) {
            Finding f = vf.original();
            sb.append("| ").append(vf.result().status()).append(" | ")
                    .append(String.format("%.0f%%", vf.result().confidence() * 100)).append(" | ")
                    .append(vf.adjustedSeverity()).append(" | ").append(escape(f.module())).append(" | ")
                    .append(escape(f.title())).append(" | ").append(escape(truncate(vf.result().poc(), 80)))
                    .append(" |\n");
        }
        sb.append("\n");

        List<ValidatedFinding> confirmedList = validated.stream()
                .filter(vf -> vf.result().status() == ExploitStatus.CONFIRMED).toList();
        if (!confirmedList.isEmpty()) {
            sb.append("## Confirmed Exploits (PoC)\n\n");
            for (ValidatedFinding vf : confirmedList) {
                Finding f = vf.original();
                sb.append("### ").append(f.module()).append(": ").append(f.title()).append("\n\n");
                sb.append("**Endpoint:** `").append(f.endpoint()).append("`  \n");
                sb.append("**Confidence:** ").append(String.format("%.0f%%", vf.result().confidence() * 100))
                        .append("  \n");
                sb.append("**Impact:** ").append(vf.result().impact()).append("  \n\n");
                sb.append("**Evidence:**\n```\n").append(safe(vf.result().evidence())).append("\n```\n\n");
                sb.append("**PoC:**\n```\n").append(safe(vf.result().poc())).append("\n```\n\n");
                sb.append("---\n\n");
            }
        }

        sb.append("**Base scan report:** ").append(basePath).append("\n");

        Files.writeString(mdPath, sb.toString());
        return mdPath.toString();
    }

    // -------------------------------------------------------------------------
    // SARIF via SarifBuilder (multi-run support)
    // -------------------------------------------------------------------------

    public String generateSarif(List<Finding> findings, String targetUrl) {
        List<Finding> sorted = findings.stream().sorted(Comparator.comparingInt(f -> ORDER.indexOf(f.severity())))
                .toList();
        SarifBuilder builder = new SarifBuilder();
        builder.addAnarCryRun(sorted, targetUrl);
        return builder.build();
    }

    /** Alias for generateSarif -- returns SARIF JSON string for stdout output. */
    public String generateSarifString(List<Finding> findings, String targetUrl) {
        return generateSarif(findings, targetUrl);
    }

    // -------------------------------------------------------------------------
    // Fusion report (AnarCry + ARTEX combined)
    // -------------------------------------------------------------------------

    public String generateFusionReport(List<Finding> local, List<Finding> remote, String targetUrl) throws IOException {
        FusionReport fusion = new FusionReport(local, remote, targetUrl);

        String timestamp = LocalDateTime.now().format(FMT);
        String base = "fusion-report-" + timestamp;

        Files.createDirectories(REPORTS_DIR);
        Path mdPath = REPORTS_DIR.resolve(base + ".md");
        Path jsonPath = REPORTS_DIR.resolve(base + ".json");

        Files.writeString(mdPath, fusion.generateMarkdown());
        Files.writeString(jsonPath, fusion.generateJson());

        return mdPath.toString();
    }

    // -------------------------------------------------------------------------
    // Internal helpers
    // -------------------------------------------------------------------------

    private static String truncate(String s, int max) {
        if (s == null) {
            return "";
        }
        return s.length() <= max ? s : s.substring(0, max) + "...";
    }

    // -------------------------------------------------------------------------
    // Internal helpers
    // -------------------------------------------------------------------------

    private static Map<String, List<Finding>> groupByRootCause(List<Finding> findings) {
        Map<String, List<Finding>> groups = new LinkedHashMap<>();
        for (Finding f : findings) {
            groups.computeIfAbsent(f.module(), k -> new ArrayList<>()).add(f);
        }
        return groups;
    }

    private static KnowledgeEntry resolveKb(String module) {
        return KnowledgeBase.getInstance().byModule(module).orElse(null);
    }

    private void appendCves(StringBuilder sb, String module) {
        KnowledgeBase kb = KnowledgeBase.getInstance();
        List<KnowledgeEntry.CveEntry> cves = kb.byModule(module).map(KnowledgeEntry::notableCves).orElse(List.of());
        if (cves.isEmpty()) {
            return;
        }
        sb.append("\n**Known CVEs:**\n\n");
        sb.append("| CVE | Product | Year | Type |\n");
        sb.append("|-----|---------|------|------|\n");
        for (KnowledgeEntry.CveEntry c : cves) {
            sb.append("| ").append(c.cve()).append(" | ").append(escape(c.product())).append(" | ").append(c.year())
                    .append(" | ").append(escape(c.type())).append(" |\n");
        }
        sb.append("\n");
    }

    private void appendCvesH1(StringBuilder sb, String module) {
        KnowledgeBase kb = KnowledgeBase.getInstance();
        List<KnowledgeEntry.CveEntry> cves = kb.byModule(module).map(KnowledgeEntry::notableCves).orElse(List.of());
        if (cves.isEmpty()) {
            return;
        }
        sb.append("## Known CVEs\n\n");
        sb.append("This vulnerability class has been assigned multiple CVEs in widely-used products:\n\n");
        for (KnowledgeEntry.CveEntry c : cves) {
            sb.append("- **").append(c.cve()).append("** (").append(c.product()).append(", ").append(c.year())
                    .append("): ").append(c.description()).append("\n");
        }
        sb.append("\n");
    }

    private String escape(String s) {
        return s == null ? "" : s.replace("|", "\\|").replace("\n", " ");
    }

    private static String safe(String s) {
        return s == null ? "(no data)" : s;
    }
}
