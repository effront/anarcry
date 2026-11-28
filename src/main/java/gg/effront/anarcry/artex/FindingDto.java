package gg.effront.anarcry.artex;

import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import gg.effront.anarcry.model.Finding;
import java.util.ArrayList;
import java.util.List;

/**
 * DTO that maps an AnarCry {@link Finding} to the ARTEX findings API format.
 *
 * @param vulnclass
 *            vulnerability class / scanner module id
 * @param name
 *            finding name
 * @param severity
 *            severity string (CRITICAL, HIGH, MEDIUM, LOW, INFO)
 * @param summary
 *            concrete evidence summary from the scan
 * @param impact
 *            description of potential impact
 * @param reproduction
 *            steps to reproduce (typically a curl command)
 * @param recommendation
 *            remediation advice
 * @param cweId
 *            CWE identifier (e.g. "CWE-89")
 * @param cvssScore
 *            CVSS v3.1 base score
 * @param cvssVector
 *            CVSS v3.1 vector string
 * @param assets
 *            list of asset references (endpoint URLs) associated with this
 *            finding
 */
public record FindingDto(String vulnclass, String name, String severity, String summary, String impact,
        String reproduction, String recommendation, String cweId, double cvssScore, String cvssVector,
        List<String> assets) {

    /** Convert an AnarCry Finding to the ARTEX DTO format. */
    public static FindingDto from(Finding f) {
        List<String> assetList = new ArrayList<>();
        if (f.endpoint() != null && !f.endpoint().isEmpty()) {
            assetList.add(f.endpoint());
        }
        return new FindingDto(f.module(), f.title(), f.severity().name(), f.evidence(), f.impact(), f.reproduction(),
                f.recommendation(), f.cweId(), f.cvssScore(), f.cvssVector(), assetList);
    }

    /** Serializes an AnarCry Finding to a JSON object for ARTEX consumption. */
    public static JsonObject toJsonObject(Finding f) {
        JsonObject obj = new JsonObject();
        obj.addProperty("vulnclass", f.module());
        obj.addProperty("name", f.title());
        obj.addProperty("severity", f.severity().name().toLowerCase());
        obj.addProperty("summary", f.evidence());
        obj.addProperty("impact", f.impact());
        obj.addProperty("reproduction", f.reproduction());
        obj.addProperty("recommendation", f.recommendation());
        obj.addProperty("cwe_id", f.cweId());
        obj.addProperty("cwe_title", f.cweTitle());
        obj.addProperty("cvss_vector", f.cvssVector());
        obj.addProperty("cvss_score", f.cvssScore());
        JsonArray assets = new JsonArray();
        if (f.endpoint() != null && !f.endpoint().isEmpty()) {
            assets.add(f.endpoint());
        }
        obj.add("assets", assets);
        return obj;
    }
}
