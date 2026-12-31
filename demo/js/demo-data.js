/**
 * NetSecure Public Live Demo Data Module
 * Pure deterministic mock data — Zero backend requests required.
 * Targets fictional host: demo.internal (192.168.56.10)
 */

window.NETSECURE_DEMO_DATA = {
    systemStatus: {
        status: "ok",
        mode: "DEMO_MODE",
        message: "Public Live Demo — No backend scanning executed."
    },
    
    scans: [
        {
            id: "demo-scan-1001",
            target: "demo.internal",
            scan_profile: "quick",
            status: "COMPLETED",
            started_at: "2026-08-22T10:15:00Z",
            completed_at: "2026-08-22T10:15:12Z",
            hosts_count: 1,
            ports_count: 3,
            findings_count: 3
        },
        {
            id: "demo-scan-1000",
            target: "192.168.56.1",
            scan_profile: "service_detection",
            status: "COMPLETED",
            started_at: "2026-08-21T14:30:00Z",
            completed_at: "2026-08-21T14:30:25Z",
            hosts_count: 1,
            ports_count: 2,
            findings_count: 2
        },
        {
            id: "demo-scan-0999",
            target: "gateway.internal",
            scan_profile: "full_tcp",
            status: "COMPLETED",
            started_at: "2026-08-20T09:00:00Z",
            completed_at: "2026-08-20T09:02:10Z",
            hosts_count: 1,
            ports_count: 4,
            findings_count: 3
        }
    ],

    activeScan: {
        id: "demo-scan-1001",
        target: "demo.internal",
        scan_profile: "quick",
        status: "COMPLETED",
        started_at: "2026-08-22T10:15:00Z",
        completed_at: "2026-08-22T10:15:12Z",
        hosts: [
            {
                address: "192.168.56.10",
                hostname: "demo.internal",
                status: "up",
                ports: [
                    {
                        port: 21,
                        protocol: "tcp",
                        state: "open",
                        service: "ftp",
                        product: "vsftpd",
                        version: "3.0.3",
                        extrainfo: "Ubuntu Linux"
                    },
                    {
                        port: 22,
                        protocol: "tcp",
                        state: "open",
                        service: "ssh",
                        product: "OpenSSH",
                        version: "8.2p1",
                        extrainfo: "Ubuntu 4ubuntu0.5"
                    },
                    {
                        port: 80,
                        protocol: "tcp",
                        state: "open",
                        service: "http",
                        product: "nginx",
                        version: "1.18.0",
                        extrainfo: "Ubuntu"
                    }
                ]
            }
        ],
        findings: [
            {
                id: "fnd-01",
                title: "Insecure Plaintext Authentication Protocol (FTP)",
                severity: "MEDIUM",
                description: "File Transfer Protocol (FTP) operates on port 21/tcp without default encryption. Authentication credentials and data transfers are transmitted in plaintext across the network.",
                evidence: "Service: vsftpd 3.0.3 detected on TCP port 21 (192.168.56.10). Plaintext FTP banners exchanged.",
                recommendation: "Disable unencrypted FTP and migrate service to SFTP (SSH File Transfer Protocol) or FTPS (FTP over TLS/SSL)."
            },
            {
                id: "fnd-02",
                title: "Exposed SSH Administrative Management Interface",
                severity: "LOW",
                description: "OpenSSH 8.2p1 is exposed on standard TCP port 22. Remote management ports should be monitored against brute-force authentication attacks.",
                evidence: "Service: OpenSSH 8.2p1 Ubuntu 4ubuntu0.5 listening on 192.168.56.10:22.",
                recommendation: "Enforce key-based authentication, disable password authentication in sshd_config, and restrict access via firewall rules or host ACLs."
            },
            {
                id: "fnd-03",
                title: "Unencrypted HTTP Web Service",
                severity: "INFORMATIONAL",
                description: "HTTP web server (nginx 1.18.0) detected on port 80/tcp without TLS/SSL encryption.",
                evidence: "Service: nginx 1.18.0 listening on 192.168.56.10:80.",
                recommendation: "Implement TLS certificate (HTTPS) and configure HTTP 301 redirect to enforce HTTPS on port 443."
            }
        ]
    }
};

// Illustrative outputs for three scenarios. These historical reference sets
// are synthetic and separate from the three clickable archive entries.
function demoComparison(id) {
    const report = window.NETSECURE_DEMO_DATA.scans.find(row => row.id === id);
    const examples = {
        'demo-scan-1001': ['unusual', 9, 0.1, [1, 2, 1]],
        'demo-scan-1000': ['typical', 9, 1, [1, 2, 2]],
        'demo-scan-0999': ['insufficient_history', 0, null, [null, null, null]]
    };
    const [status, baseline_size, tail_fraction, medians] = examples[id];
    const counts = [report.hosts_count, report.ports_count, report.findings_count];
    return {
        status, baseline_size, minimum_history: 9, tail_fraction,
        metrics: ['Hosts', 'Open ports', 'Findings'].map((name, i) => ({
            name, current: counts[i], median: medians[i],
            delta: medians[i] === null ? null : counts[i] - medians[i]
        }))
    };
}
