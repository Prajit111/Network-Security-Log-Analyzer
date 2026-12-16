export const POSTGRES_SCHEMA_SQL = `-- PostgreSQL Schema for Network Security Log Analyzer
-- Stores ingested CSV / PCAP-derived flow logs and aggregated incident summaries

CREATE TABLE IF NOT EXISTS flow_logs (
    id              BIGSERIAL PRIMARY KEY,
    workspace_id    VARCHAR(128) NOT NULL,
    event_ts        TIMESTAMPTZ NOT NULL,
    src_ip          INET NOT NULL,
    src_port        INTEGER NOT NULL CHECK (src_port BETWEEN 0 AND 65535),
    dst_ip          INET NOT NULL,
    dst_port        INTEGER NOT NULL CHECK (dst_port BETWEEN 0 AND 65535),
    protocol        VARCHAR(16) NOT NULL,
    bytes           BIGINT NOT NULL DEFAULT 0,
    packets         INTEGER NOT NULL DEFAULT 1,
    tcp_flags       VARCHAR(32),
    payload_snippet VARCHAR(512),
    severity        VARCHAR(16) NOT NULL DEFAULT 'normal',
    threat_type     VARCHAR(120) NOT NULL DEFAULT 'Normal Traffic',
    rule_matched    VARCHAR(120) NOT NULL DEFAULT 'NONE',
    ingested_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_flow_logs_src_ip ON flow_logs (src_ip);
CREATE INDEX IF NOT EXISTS idx_flow_logs_severity ON flow_logs (severity);
CREATE INDEX IF NOT EXISTS idx_flow_logs_event_ts ON flow_logs (event_ts DESC);
CREATE INDEX IF NOT EXISTS idx_flow_logs_dst_port ON flow_logs (dst_port);

CREATE TABLE IF NOT EXISTS security_incidents (
    id              BIGSERIAL PRIMARY KEY,
    workspace_id    VARCHAR(128) NOT NULL,
    src_ip          INET NOT NULL,
    threat_category VARCHAR(120) NOT NULL,
    severity        VARCHAR(16) NOT NULL,
    flow_count      INTEGER NOT NULL,
    total_bytes     BIGINT NOT NULL,
    target_ports    INTEGER[] NOT NULL,
    first_seen      TIMESTAMPTZ NOT NULL,
    last_seen       TIMESTAMPTZ NOT NULL,
    status          VARCHAR(24) NOT NULL DEFAULT 'open',
    summary         TEXT NOT NULL,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (workspace_id, src_ip, threat_category)
);

CREATE OR REPLACE VIEW v_incident_summary AS
SELECT
    src_ip,
    threat_category,
    severity,
    status,
    flow_count,
    total_bytes,
    array_length(target_ports, 1) AS target_port_count,
    first_seen,
    last_seen
FROM security_incidents
ORDER BY
    CASE severity
        WHEN 'critical' THEN 1
        WHEN 'high' THEN 2
        WHEN 'medium' THEN 3
        ELSE 4
    END,
    flow_count DESC;
`;

export const INCIDENT_REPORTS_SQL = `-- Analytical SQL Incident Summary Queries (PostgreSQL)

-- 1. Top Suspicious Source IPs by Hit Count & Byte Volume
SELECT
    src_ip,
    COUNT(*) AS suspicious_flows,
    COUNT(DISTINCT dst_port) AS targeted_ports,
    SUM(bytes) AS total_bytes,
    MAX(event_ts) AS last_activity
FROM flow_logs
WHERE severity <> 'normal'
GROUP BY src_ip
ORDER BY suspicious_flows DESC, total_bytes DESC
LIMIT 20;

-- 2. Port Scan Reconnaissance Detection (>= 4 distinct destination ports with SYN)
SELECT
    src_ip,
    COUNT(DISTINCT dst_port) AS distinct_ports_probed,
    ARRAY_AGG(DISTINCT dst_port ORDER BY dst_port) AS ports,
    MIN(event_ts) AS scan_start,
    MAX(event_ts) AS scan_end
FROM flow_logs
WHERE tcp_flags ILIKE '%SYN%'
GROUP BY src_ip
HAVING COUNT(DISTINCT dst_port) >= 4
ORDER BY distinct_ports_probed DESC;

-- 3. Deep-Packet Payload Signature Summary (SQLi, RCE, Directory Traversal)
SELECT
    rule_matched,
    threat_type,
    severity,
    COUNT(*) AS match_count,
    COUNT(DISTINCT src_ip) AS unique_attackers
FROM flow_logs
WHERE rule_matched LIKE 'SIG_%'
GROUP BY rule_matched, threat_type, severity
ORDER BY match_count DESC;
`;

export const JAVA_ANALYZER_SOURCE = `package com.netsentinel.analyzer;

import java.io.BufferedReader;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.*;
import java.time.Instant;
import java.util.*;
import java.util.regex.Pattern;

/**
 * Network Security Log Analyzer — Java 21 + PostgreSQL JDBC
 * Ingests CSV / PCAP-derived flow logs, detects suspicious IP, protocol,
 * port-scan, and payload patterns, and persists incident summaries.
 */
public class NetworkLogAnalyzer {

    private static final Set<Integer> HIGH_RISK_PORTS = Set.of(21, 23, 445, 3389, 4444, 6667, 9050);
    private static final Pattern SQLI_PATTERN = Pattern.compile(
            "(\\\\bUNION\\\\s+SELECT\\\\b|'\\\\s*OR\\\\s*'1'\\\\s*=\\\\s*'1|xp_cmdshell|INFORMATION_SCHEMA)",
            Pattern.CASE_INSENSITIVE
    );
    private static final Pattern RCE_PATTERN = Pattern.compile(
            "(/bin/sh|bash\\\\s+-i|nc\\\\s+-e|curl\\\\s+.*\\\\|\\\\s*sh|powershell\\\\s+-enc)",
            Pattern.CASE_INSENSITIVE
    );

    public record FlowEntry(
            Instant timestamp, String srcIp, int srcPort, String dstIp, int dstPort,
            String protocol, long bytes, int packets, String flags, String payload,
            String severity, String threatType, String ruleMatched
    ) {}

    public static void main(String[] args) throws Exception {
        String jdbcUrl = System.getenv("JDBC_DATABASE_URL");
        String dbUser = System.getenv("PGUSER");
        String dbPass = System.getenv("PGPASSWORD");
        Path csvPath = Path.of(args.length > 0 ? args[0] : "flow_logs.csv");

        List<FlowEntry> analyzed = ingestAndDetect(csvPath);
        try (Connection conn = DriverManager.getConnection(jdbcUrl, dbUser, dbPass)) {
            conn.setAutoCommit(false);
            persistFlows(conn, "default-workspace", analyzed);
            rebuildIncidentSummary(conn, "default-workspace");
            conn.commit();
        }
        System.out.printf("Ingested %d flow records and updated SQL incident summaries.%n", analyzed.size());
    }

    public static List<FlowEntry> ingestAndDetect(Path csvPath) throws IOException {
        List<String[]> rawRows = new ArrayList<>();
        Map<String, Set<Integer>> fanOut = new HashMap<>();

        try (BufferedReader reader = Files.newBufferedReader(csvPath)) {
            String line;
            boolean header = true;
            while ((line = reader.readLine()) != null) {
                if (header) { header = false; continue; }
                String[] cols = line.split(",", 10);
                if (cols.length < 7) continue;
                rawRows.add(cols);
                fanOut.computeIfAbsent(cols[1].trim(), k -> new HashSet<>())
                        .add(Integer.parseInt(cols[4].trim()));
            }
        }

        List<FlowEntry> entries = new ArrayList<>(rawRows.size());
        for (String[] cols : rawRows) {
            Instant ts = Instant.parse(cols[0].trim());
            String srcIp = cols[1].trim();
            int srcPort = Integer.parseInt(cols[2].trim());
            String dstIp = cols[3].trim();
            int dstPort = Integer.parseInt(cols[4].trim());
            String proto = cols[5].trim().toUpperCase();
            long bytes = Long.parseLong(cols[6].trim());
            int pkts = cols.length > 7 ? Integer.parseInt(cols[7].trim()) : 1;
            String flags = cols.length > 8 ? cols[8].trim() : "";
            String payload = cols.length > 9 ? cols[9].trim() : "";

            String severity = "normal";
            String threat = "Normal Traffic";
            String rule = "NONE";

            if (SQLI_PATTERN.matcher(payload).find()) {
                severity = "critical"; threat = "SQL Injection Payload"; rule = "SIG_SQLI_INJECTION";
            } else if (RCE_PATTERN.matcher(payload).find()) {
                severity = "critical"; threat = "Remote Command Execution"; rule = "SIG_RCE_SHELL";
            } else if (fanOut.getOrDefault(srcIp, Set.of()).size() >= 4 && flags.contains("SYN")) {
                severity = "high"; threat = "Port Scan / Reconnaissance"; rule = "BEHAV_PORT_SCAN_FANOUT";
            } else if (HIGH_RISK_PORTS.contains(dstPort)) {
                severity = "high"; threat = "High-Risk Service Probe"; rule = "PORT_" + dstPort;
            } else if (dstPort == 53 && bytes > 512) {
                severity = "high"; threat = "Suspected DNS Tunneling"; rule = "PROTO_DNS_EXFIL_SIZE";
            }

            entries.add(new FlowEntry(ts, srcIp, srcPort, dstIp, dstPort, proto, bytes, pkts, flags, payload, severity, threat, rule));
        }
        return entries;
    }

    private static void persistFlows(Connection conn, String workspaceId, List<FlowEntry> flows) throws SQLException {
        String sql = """
            INSERT INTO flow_logs
              (workspace_id, event_ts, src_ip, src_port, dst_ip, dst_port, protocol, bytes, packets, tcp_flags, payload_snippet, severity, threat_type, rule_matched)
            VALUES (?, ?, ?::inet, ?, ?::inet, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """;
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            for (FlowEntry f : flows) {
                ps.setString(1, workspaceId);
                ps.setTimestamp(2, Timestamp.from(f.timestamp()));
                ps.setString(3, f.srcIp());
                ps.setInt(4, f.srcPort());
                ps.setString(5, f.dstIp());
                ps.setInt(6, f.dstPort());
                ps.setString(7, f.protocol());
                ps.setLong(8, f.bytes());
                ps.setInt(9, f.packets());
                ps.setString(10, f.flags());
                ps.setString(11, f.payload());
                ps.setString(12, f.severity());
                ps.setString(13, f.threatType());
                ps.setString(14, f.ruleMatched());
                ps.addBatch();
            }
            ps.executeBatch();
        }
    }

    private static void rebuildIncidentSummary(Connection conn, String workspaceId) throws SQLException {
        String sql = """
            INSERT INTO security_incidents
              (workspace_id, src_ip, threat_category, severity, flow_count, total_bytes, target_ports, first_seen, last_seen, status, summary)
            SELECT
              workspace_id, src_ip, threat_type,
              MAX(severity), COUNT(*), SUM(bytes),
              ARRAY_AGG(DISTINCT dst_port), MIN(event_ts), MAX(event_ts),
              'open', 'Aggregated from ' || COUNT(*) || ' flagged flow(s)'
            FROM flow_logs
            WHERE workspace_id = ? AND severity <> 'normal'
            GROUP BY workspace_id, src_ip, threat_type
            ON CONFLICT (workspace_id, src_ip, threat_category) DO UPDATE SET
              flow_count = EXCLUDED.flow_count,
              total_bytes = EXCLUDED.total_bytes,
              target_ports = EXCLUDED.target_ports,
              last_seen = EXCLUDED.last_seen,
              updated_at = NOW()
            """;
        try (PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, workspaceId);
            ps.executeUpdate();
        }
    }
}
`;
