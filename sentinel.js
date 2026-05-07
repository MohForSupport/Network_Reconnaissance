(function () {
  "use strict";

  const API_DEFAULT = "http://localhost:8090";
  const STORAGE_SCAN = "sentinel:lastScan";
  const STORAGE_FINDING = "sentinel:selectedFinding";
  const STORAGE_API = "sentinel:apiBase";
  const PUBLIC_PORTS = new Set(["80", "443"]);
  const COMMON_PORTS_100 = "7,9,13,21,22,23,25,26,37,53,79,80,81,88,106,110,111,113,119,135,139,143,144,179,199,389,427,443,444,445,465,513,514,515,543,544,548,554,587,631,646,873,990,993,995,1025,1026,1027,1028,1029,1110,1433,1720,1723,1755,1900,2000,2001,2049,2121,2717,3000,3128,3306,3389,3986,4899,5000,5009,5051,5060,5101,5190,5357,5432,5631,5666,5800,5900,6000,6001,6646,7070,8000,8008,8009,8080,8081,8443,8888,9100,9999,10000,32768,49152,49153,49154,49155,49156,49157";

  const PORT_CATALOG = {
    "21": {
      service: "ftp",
      title: "Cleartext FTP exposure",
      risk: "High",
      cvss: 7.5,
      cwe: "CWE-319",
      summary: "FTP commonly sends credentials and file data without encryption.",
      impact: [
        "Credentials can be captured by anyone with network visibility.",
        "File transfers may expose sensitive operational data.",
        "Reused passwords can create a path into adjacent systems."
      ],
      remediation: [
        "Disable FTP where it is not required.",
        "Move file transfer workflows to SFTP or FTPS.",
        "Rotate credentials that were used with FTP."
      ]
    },
    "22": {
      service: "ssh",
      title: "Exposed SSH management",
      risk: "Medium",
      cvss: 5.3,
      cwe: "CWE-284",
      summary: "Remote administration is reachable from the scanned network path.",
      impact: [
        "Password spraying and brute-force attempts may target this host.",
        "Weak credentials or old SSH versions can expose administrative access."
      ],
      remediation: [
        "Restrict SSH to trusted administration networks.",
        "Require key-based authentication and disable password login.",
        "Keep OpenSSH and host keys current."
      ]
    },
    "23": {
      service: "telnet",
      title: "Telnet remote access exposure",
      risk: "Critical",
      cvss: 8.6,
      cwe: "CWE-319",
      summary: "Telnet exposes interactive login traffic without transport encryption.",
      impact: [
        "Usernames and passwords can be intercepted in cleartext.",
        "Interactive shell access can be abused after credential capture."
      ],
      remediation: [
        "Disable Telnet on the host.",
        "Use SSH with strong authentication.",
        "Block inbound Telnet at the firewall."
      ]
    },
    "25": {
      service: "smtp",
      title: "SMTP service exposure",
      risk: "Medium",
      cvss: 5.0,
      cwe: "CWE-200",
      summary: "Mail transfer services can leak banners, relay behavior, and user data.",
      impact: [
        "Misconfigured relay rules may enable mail abuse.",
        "Service banners can reveal software versions."
      ],
      remediation: [
        "Verify relay restrictions and authentication rules.",
        "Limit SMTP access to approved senders.",
        "Disable verbose banners where possible."
      ]
    },
    "53": {
      service: "dns",
      title: "DNS resolver exposure",
      risk: "Medium",
      cvss: 5.3,
      cwe: "CWE-200",
      summary: "DNS services can disclose zone data or amplify traffic if misconfigured.",
      impact: [
        "Open recursion may be abused for amplification.",
        "Zone transfer mistakes can expose internal names."
      ],
      remediation: [
        "Disable open recursion for untrusted clients.",
        "Restrict zone transfers to approved name servers.",
        "Review split-horizon DNS boundaries."
      ]
    },
    "110": {
      service: "pop3",
      title: "POP3 mail access exposure",
      risk: "High",
      cvss: 7.1,
      cwe: "CWE-319",
      summary: "POP3 may expose mailbox credentials when TLS is not enforced.",
      impact: [
        "Mailbox credentials can be captured.",
        "Mail content can be downloaded by unauthorized users."
      ],
      remediation: [
        "Require POP3S or disable POP3.",
        "Move users to modern mail access controls.",
        "Rotate mailbox passwords after remediation."
      ]
    },
    "139": {
      service: "netbios-ssn",
      title: "NetBIOS session service exposure",
      risk: "High",
      cvss: 7.0,
      cwe: "CWE-200",
      summary: "Legacy Windows file sharing surfaces are reachable.",
      impact: [
        "Host and share metadata may be exposed.",
        "Legacy protocols expand lateral movement options."
      ],
      remediation: [
        "Block NetBIOS from untrusted networks.",
        "Disable legacy file sharing where possible.",
        "Move sharing to SMB with strict access controls."
      ]
    },
    "445": {
      service: "microsoft-ds",
      title: "SMB file sharing exposure",
      risk: "High",
      cvss: 7.5,
      cwe: "CWE-284",
      summary: "SMB is reachable and should be treated as a sensitive internal service.",
      impact: [
        "Weak shares can expose sensitive files.",
        "SMB exposure increases ransomware and lateral movement risk."
      ],
      remediation: [
        "Restrict SMB to trusted internal segments.",
        "Disable SMBv1 and enforce signing where appropriate.",
        "Audit share permissions."
      ]
    },
    "143": {
      service: "imap",
      title: "IMAP mail access exposure",
      risk: "Medium",
      cvss: 5.7,
      cwe: "CWE-319",
      summary: "IMAP should enforce TLS and strong authentication.",
      impact: [
        "Mailbox access can be targeted for credential attacks.",
        "Unencrypted sessions can expose mail data."
      ],
      remediation: [
        "Require IMAPS or STARTTLS.",
        "Block direct access where a mail gateway should be used.",
        "Enable multi-factor authentication where supported."
      ]
    },
    "1433": {
      service: "mssql",
      title: "Microsoft SQL Server exposure",
      risk: "High",
      cvss: 7.5,
      cwe: "CWE-284",
      summary: "Database services should not be broadly reachable.",
      impact: [
        "Authentication attacks can target database users.",
        "Successful access may expose application data."
      ],
      remediation: [
        "Restrict database access to application servers.",
        "Require encrypted connections.",
        "Audit privileged database accounts."
      ]
    },
    "1521": {
      service: "oracle",
      title: "Oracle database listener exposure",
      risk: "High",
      cvss: 7.5,
      cwe: "CWE-284",
      summary: "Oracle database listeners expose a sensitive data tier.",
      impact: [
        "Database metadata and authentication endpoints are reachable.",
        "Weak accounts can lead to data compromise."
      ],
      remediation: [
        "Allow database listener access only from trusted clients.",
        "Patch Oracle components and audit listener settings.",
        "Require strong authentication controls."
      ]
    },
    "3306": {
      service: "mysql",
      title: "MySQL database exposure",
      risk: "High",
      cvss: 7.5,
      cwe: "CWE-284",
      summary: "MySQL is reachable from the scan path.",
      impact: [
        "Database login endpoints can be attacked directly.",
        "Application data may be exposed after credential compromise."
      ],
      remediation: [
        "Bind MySQL to private interfaces where possible.",
        "Restrict access with firewall rules.",
        "Review users allowed to connect remotely."
      ]
    },
    "3389": {
      service: "rdp",
      title: "Remote Desktop exposure",
      risk: "High",
      cvss: 8.0,
      cwe: "CWE-284",
      summary: "RDP is an administrative access path and a common attack target.",
      impact: [
        "Password attacks can target interactive login.",
        "Unpatched RDP services may expose critical vulnerabilities."
      ],
      remediation: [
        "Place RDP behind VPN or a privileged access gateway.",
        "Require multi-factor authentication.",
        "Enable network level authentication and patch promptly."
      ]
    },
    "5432": {
      service: "postgresql",
      title: "PostgreSQL database exposure",
      risk: "High",
      cvss: 7.5,
      cwe: "CWE-284",
      summary: "PostgreSQL should be limited to trusted application paths.",
      impact: [
        "Database accounts can be attacked directly.",
        "Compromise can expose sensitive tables and credentials."
      ],
      remediation: [
        "Restrict PostgreSQL listener access.",
        "Review pg_hba.conf rules.",
        "Require TLS for remote clients."
      ]
    },
    "5900": {
      service: "vnc",
      title: "VNC remote console exposure",
      risk: "High",
      cvss: 7.4,
      cwe: "CWE-284",
      summary: "VNC exposes graphical remote access and often has weak protection.",
      impact: [
        "Remote screen access can expose sensitive workstations.",
        "Weak VNC passwords can be brute forced."
      ],
      remediation: [
        "Disable VNC where possible.",
        "Tunnel VNC through VPN or SSH.",
        "Require strong unique credentials."
      ]
    },
    "6379": {
      service: "redis",
      title: "Redis service exposure",
      risk: "Critical",
      cvss: 9.0,
      cwe: "CWE-284",
      summary: "Redis is frequently deployed without authentication and should be private.",
      impact: [
        "Unauthenticated access can expose cached secrets.",
        "Misuse can lead to data modification or command execution chains."
      ],
      remediation: [
        "Bind Redis to localhost or private networks.",
        "Enable authentication and protected mode.",
        "Block inbound Redis from untrusted segments."
      ]
    },
    "8080": {
      service: "http-alt",
      title: "Alternate web or admin service exposure",
      risk: "Medium",
      cvss: 5.3,
      cwe: "CWE-200",
      summary: "Non-standard web ports often host admin consoles or staging apps.",
      impact: [
        "Administrative interfaces may be exposed.",
        "Development services can leak debug data."
      ],
      remediation: [
        "Confirm the service is intended to be public.",
        "Require authentication and TLS.",
        "Restrict admin paths by network."
      ]
    },
    "8443": {
      service: "https-alt",
      title: "Alternate TLS web service exposure",
      risk: "Medium",
      cvss: 5.3,
      cwe: "CWE-200",
      summary: "Alternate HTTPS ports can expose admin applications.",
      impact: [
        "Management consoles may be discoverable.",
        "TLS configuration may differ from the public web edge."
      ],
      remediation: [
        "Verify this service is approved for exposure.",
        "Restrict management interfaces.",
        "Review TLS certificates and cipher policy."
      ]
    },
    "9200": {
      service: "elasticsearch",
      title: "Elasticsearch API exposure",
      risk: "Critical",
      cvss: 9.1,
      cwe: "CWE-284",
      summary: "Elasticsearch APIs can expose indexes and operational data.",
      impact: [
        "Indexes may be readable or writable without proper controls.",
        "Sensitive logs and documents can be disclosed."
      ],
      remediation: [
        "Do not expose Elasticsearch directly.",
        "Enable authentication and TLS.",
        "Restrict access to trusted application networks."
      ]
    },
    "27017": {
      service: "mongodb",
      title: "MongoDB database exposure",
      risk: "Critical",
      cvss: 9.1,
      cwe: "CWE-284",
      summary: "MongoDB should not be reachable from untrusted networks.",
      impact: [
        "Unauthenticated or weakly protected databases may expose collections.",
        "Data tampering or deletion may be possible after compromise."
      ],
      remediation: [
        "Bind MongoDB to private interfaces.",
        "Require authentication and TLS.",
        "Restrict network access to application servers."
      ]
    }
  };

  const SERVICE_NAMES = {
    "20": "ftp-data",
    "21": "ftp",
    "22": "ssh",
    "23": "telnet",
    "25": "smtp",
    "53": "dns",
    "80": "http",
    "110": "pop3",
    "139": "netbios-ssn",
    "143": "imap",
    "443": "https",
    "445": "microsoft-ds",
    "587": "smtp-submission",
    "993": "imaps",
    "995": "pop3s",
    "1433": "mssql",
    "1521": "oracle",
    "3306": "mysql",
    "3389": "rdp",
    "5432": "postgresql",
    "5900": "vnc",
    "6379": "redis",
    "8000": "http-alt",
    "8080": "http-alt",
    "8443": "https-alt",
    "9000": "app-service",
    "9200": "elasticsearch",
    "27017": "mongodb"
  };

  let activeHomeController = null;

  const $ = (selector, root = document) => root.querySelector(selector);
  const $$ = (selector, root = document) => Array.from(root.querySelectorAll(selector));

  document.addEventListener("DOMContentLoaded", () => {
    initCommon();

    const page = document.body.dataset.page;
    if (page === "home") initHome();
    if (page === "ports") initPortScanner();
    if (page === "report") initReport();
  });

  function initCommon() {
    const apiLabel = $("#apiBaseLabel");
    if (apiLabel) apiLabel.textContent = apiBase();

    const searchForm = $("#globalSearchForm");
    if (searchForm) {
      searchForm.addEventListener("submit", (event) => {
        event.preventDefault();
        const query = ($("#globalSearchInput")?.value || "").trim();
        if (!query) return;

        if (isIPv4(query)) {
          window.location.href = `PortScanner.html?ip=${encodeURIComponent(query)}`;
          return;
        }

        if (looksASN(query)) {
          window.location.href = `HomePage.html?q=${encodeURIComponent(query)}`;
          return;
        }

        if (looksCIDRList(query)) {
          window.location.href = `HomePage.html?mode=cidr&q=${encodeURIComponent(query)}`;
          return;
        }

        showToast("warn", "Search not recognized", "Search accepts an ASN, CIDR, or IPv4 address.");
      });
    }

    document.addEventListener("click", (event) => {
      const actionTarget = event.target.closest("[data-action]");
      if (!actionTarget) return;

      const action = actionTarget.dataset.action;

      if (action === "new-scan") {
        localStorage.removeItem(STORAGE_SCAN);
        localStorage.removeItem(STORAGE_FINDING);
        window.location.href = "HomePage.html";
      }

      if (action === "settings") {
        openSettingsDialog();
      }

      if (action === "close-settings") {
        closeSettingsDialog();
      }

      if (action === "save-settings") {
        const value = ($("#apiBaseInput")?.value || "").trim().replace(/\/+$/, "");
        if (value) localStorage.setItem(STORAGE_API, value);
        closeSettingsDialog();
        showToast("good", "API endpoint saved", value || apiBase());
        const label = $("#apiBaseLabel");
        if (label) label.textContent = apiBase();
      }

      if (action === "notifications") {
        const target = $("#alertsPanel") || $("#findingsPanel");
        if (target) {
          target.scrollIntoView({ behavior: "smooth", block: "start" });
        } else {
          showToast("good", "No active alerts", "Run a scan to populate the alert queue.");
        }
      }

      if (action === "shield") {
        const scan = readJSON(STORAGE_SCAN, null);
        const finding = readJSON(STORAGE_FINDING, null) || scan?.alerts?.[0] || scan?.findings?.[0];
        if (finding) {
          writeJSON(STORAGE_FINDING, finding);
          window.location.href = "Vulnerabilities_page.html";
        } else {
          showToast("warn", "No finding selected", "Check vulnerabilities from an open non-public port first.");
        }
      }

      if (action === "copy-json") {
        const data = actionTarget.dataset.copy === "finding"
          ? readJSON(STORAGE_FINDING, {})
          : readJSON(STORAGE_SCAN, {});
        copyText(JSON.stringify(data, null, 2));
      }
    });

    const dialog = $("#settingsDialog");
    if (dialog) {
      dialog.addEventListener("click", (event) => {
        if (event.target === dialog) closeSettingsDialog();
      });
    }
  }

  function initHome() {
    const form = $("#huntForm");
    const targetInput = $("#targetInput");
    const params = new URLSearchParams(window.location.search);
    const query = params.get("q");
    const mode = params.get("mode");
    if (mode === "cidr" && $("#targetMode")) $("#targetMode").value = "cidr";
    if (query && targetInput) targetInput.value = query;

    setupTargetModeControl();
    setupPortModeControl("homePortMode", "homePortRange");
    renderHome(readJSON(STORAGE_SCAN, emptyScan()));

    form?.addEventListener("submit", runHunt);
    $("#stopScanBtn")?.addEventListener("click", stopHunt);
    $("#exportScanBtn")?.addEventListener("click", exportScan);
    $("#clearScanBtn")?.addEventListener("click", () => {
      localStorage.removeItem(STORAGE_SCAN);
      renderHome(emptyScan());
      showToast("good", "Workspace cleared", "Scan tables are ready for a new run.");
    });

    $("#assetFilter")?.addEventListener("input", () => renderHome(readJSON(STORAGE_SCAN, emptyScan())));

    document.addEventListener("click", (event) => {
      const viewHost = event.target.closest("[data-view-host]");
      if (viewHost) {
        const ip = viewHost.dataset.viewHost;
        window.location.href = `PortScanner.html?ip=${encodeURIComponent(ip)}`;
      }

      const report = event.target.closest("[data-report-finding]");
      if (report) {
        const finding = findFindingById(report.dataset.reportFinding);
        if (finding) {
          writeJSON(STORAGE_FINDING, finding);
          window.location.href = "Vulnerabilities_page.html";
        }
      }
    });
  }

  async function runHunt(event) {
    event.preventDefault();
    if (activeHomeController) activeHomeController.abort();

    const targetType = ($("#targetMode")?.value || "asn").trim();
    const target = ($("#targetInput")?.value || "").trim();
    const portMode = ($("#homePortMode")?.value || "top100").trim();
    const portRange = selectedPortRange("homePortMode", "homePortRange");
    const scanType = ($("#homeScanType")?.value || "Standard (T3)").trim();
    const maxHosts = parsePositiveInt($("#maxHosts")?.value, 0);
    const concurrency = Math.max(1, Math.min(parsePositiveInt($("#scanConcurrency")?.value, 3), 8));

    if (targetType === "asn" && !looksASN(target)) {
      showToast("bad", "Invalid ASN", "Use a value like AS32934 or 32934.");
      return;
    }

    if (targetType === "cidr" && !looksCIDRList(target)) {
      showToast("bad", "Invalid CIDR", "Use a value like 192.168.1.0/24. Multiple CIDRs can be separated by commas.");
      return;
    }

    activeHomeController = new AbortController();
    toggleHomeRunning(true);

    const scan = emptyScan();
    scan.targetType = targetType;
    scan.target = targetType === "asn" ? normalizeASN(target) : target;
    scan.asn = targetType === "asn" ? normalizeASN(target) : "";
    scan.cidrs = targetType === "cidr" ? parseCIDRsFromText(target) : [];
    scan.portMode = portMode;
    scan.portRange = portRange;
    scan.scanType = scanType;
    scan.maxHosts = maxHosts;
    scan.startedAt = new Date().toISOString();
    scan.status = targetType === "asn" ? "Discovering CIDRs" : "Expanding CIDRs";
    scan.progress = 3;
    writeJSON(STORAGE_SCAN, scan);
    renderHome(scan);
    setStages(["asn"]);

    try {
      const discovery = await callApi("/run", {
        targetType,
        ip: scan.target,
        asn: targetType === "asn" ? scan.asn : "",
        cidr: targetType === "cidr" ? target : "",
        MaxHosts: maxHosts
      }, activeHomeController.signal);

      scan.rawDiscovery = discovery.output || "";
      scan.cidrs = extractCIDRs(discovery);
      scan.ips = extractIPs(discovery, scan.cidrs, maxHosts);
      scan.hosts = scan.ips.map((ip) => ({
        ip,
        status: "Queued",
        ports: [],
        openPorts: [],
        alerts: [],
        raw: ""
      }));
      scan.status = scan.ips.length ? "Scanning ports" : "No hosts returned";
      scan.progress = scan.ips.length ? 20 : 100;
      writeJSON(STORAGE_SCAN, scan);
      renderHome(scan);
      setStages(["asn", "cidr", "ips"]);

      if (!scan.ips.length) {
        showToast("warn", "No IPs returned", "No expandable IPv4 CIDR ranges were returned.");
        return;
      }

      await scanHostQueue(scan, { portRange, scanType, concurrency, signal: activeHomeController.signal });
      scan.status = "Complete";
      scan.completedAt = new Date().toISOString();
      scan.progress = 100;
      writeJSON(STORAGE_SCAN, scan);
      renderHome(scan);
      setStages(["asn", "cidr", "ips", "ports", "alerts"]);

      const alertText = scan.alerts.length === 1 ? "1 alert" : `${scan.alerts.length} alerts`;
      showToast(scan.alerts.length ? "warn" : "good", "Scan complete", `${scan.hosts.length} hosts scanned, ${alertText}.`);
    } catch (error) {
      const latest = readJSON(STORAGE_SCAN, scan);
      latest.status = activeHomeController?.signal.aborted ? "Stopped" : "Error";
      latest.error = error.message;
      latest.progress = latest.progress || 100;
      writeJSON(STORAGE_SCAN, latest);
      renderHome(latest);
      showToast(activeHomeController?.signal.aborted ? "warn" : "bad", latest.status, error.message);
    } finally {
      toggleHomeRunning(false);
      activeHomeController = null;
    }
  }

  function stopHunt() {
    if (activeHomeController) {
      activeHomeController.abort();
      showToast("warn", "Stopping scan", "In-flight scan requests are being cancelled.");
    }
  }

  async function scanHostQueue(scan, options) {
    let next = 0;
    let completed = 0;
    const total = scan.hosts.length;

    async function worker() {
      while (next < total && !options.signal.aborted) {
        const index = next;
        next += 1;
        await scanSingleHostForHome(scan, index, options);
        completed += 1;
        scan.progress = 20 + Math.round((completed / total) * 75);
        scan.status = `Scanning ${completed} of ${total}`;
        writeJSON(STORAGE_SCAN, scan);
        renderHome(scan);
      }
    }

    const workers = Array.from({ length: Math.min(options.concurrency, total) }, () => worker());
    await Promise.all(workers);
  }

  async function scanSingleHostForHome(scan, index, options) {
    const host = scan.hosts[index];
    host.status = "Scanning";
    host.startedAt = new Date().toISOString();
    renderHome(scan);

    try {
      const result = await scanPorts(host.ip, options.scanType, options.portRange, options.signal);
      host.raw = result.output || "";
      host.ports = parsePortOutput(host.raw, host.ip);
      host.openPorts = host.ports.filter((port) => port.state === "open");
      host.latency = parseLatency(host.raw);
      host.mac = parseMac(host.raw);
      host.os = parseOS(host.raw);
      host.alerts = host.openPorts
        .filter((port) => !PUBLIC_PORTS.has(String(port.port)))
        .map((port) => findingFromPort(host.ip, port, { ...scan, raw: host.raw, latency: host.latency }));
      host.status = host.alerts.length ? "Alert" : "Scanned";
      host.completedAt = new Date().toISOString();

      scan.alerts = flattenAlerts(scan.hosts);
      if (host.alerts.length) {
        const ports = host.alerts.map((finding) => finding.port).join(", ");
        showToast("warn", `Open non-public port on ${host.ip}`, `Port ${ports} triggered an alert.`);
      }
    } catch (error) {
      if (options.signal.aborted) throw error;
      host.status = "Error";
      host.error = error.message;
      host.completedAt = new Date().toISOString();
    }
  }

  function renderHome(scan) {
    scan = scan || emptyScan();
    setText("#metricCidrs", scan.cidrs?.length || 0);
    setText("#metricHosts", scan.hosts?.length || scan.ips?.length || 0);
    setText("#metricScanned", (scan.hosts || []).filter((host) => ["Scanned", "Alert", "Error"].includes(host.status)).length);
    setText("#metricAlerts", scan.alerts?.length || 0);
    setText("#scanStatusText", scan.status || "Ready");
    setText("#scanScopeText", scan.target ? `${scan.target} | ${displayPortRange(scan.portMode, scan.portRange)}` : "No active target");
    setProgress(scan.progress || 0);

    renderCIDRs(scan.cidrs || []);
    renderAssets(scan.hosts || []);
    renderAlerts(scan.alerts || []);
  }

  function renderCIDRs(cidrs) {
    const body = $("#cidrRows");
    if (!body) return;
    if (!cidrs.length) {
      body.innerHTML = rowEmpty(3, "CIDR ranges will appear after ASN discovery.");
      return;
    }

    body.innerHTML = cidrs.map((cidr, index) => `
      <tr>
        <td class="mono">${escapeHtml(String(index + 1))}</td>
        <td class="mono">${escapeHtml(cidr)}</td>
        <td><span class="pill info">asn2cidr</span></td>
      </tr>
    `).join("");
  }

  function renderAssets(hosts) {
    const body = $("#assetRows");
    if (!body) return;
    const filter = ($("#assetFilter")?.value || "").trim().toLowerCase();
    const filtered = hosts.filter((host) => !filter || host.ip.toLowerCase().includes(filter) || (host.status || "").toLowerCase().includes(filter));

    if (!filtered.length) {
      body.innerHTML = rowEmpty(6, "Discovered IPs and port scan status will appear here.");
      return;
    }

    body.innerHTML = filtered.map((host) => {
      const open = host.openPorts || [];
      const alerts = host.alerts || [];
      return `
        <tr>
          <td><span class="pill ${statusClass(host.status)}">${escapeHtml(host.status || "Queued")}</span></td>
          <td class="mono">${escapeHtml(host.ip)}</td>
          <td>${open.length ? open.map((port) => `<span class="pill ${PUBLIC_PORTS.has(String(port.port)) ? "good" : "warn"}">${escapeHtml(port.port)}</span>`).join(" ") : '<span class="pill neutral">None</span>'}</td>
          <td>${alerts.length ? `<span class="pill bad">${alerts.length}</span>` : '<span class="pill good">0</span>'}</td>
          <td class="mono">${escapeHtml(host.latency || "-")}</td>
          <td><button class="button ghost" type="button" data-view-host="${escapeHtml(host.ip)}"><span class="material-symbols-outlined" aria-hidden="true">terminal</span>View</button></td>
        </tr>
      `;
    }).join("");
  }

  function renderAlerts(alerts) {
    const list = $("#alertList");
    if (!list) return;
    if (!alerts.length) {
      list.innerHTML = `<div class="empty-state">Alerts are created only for open ports other than 80 and 443.</div>`;
      return;
    }

    list.innerHTML = alerts.map((finding) => `
      <article class="alert-item">
        <div>
          <strong>${escapeHtml(finding.title)}</strong>
          <small class="mono">${escapeHtml(finding.ip)}:${escapeHtml(finding.port)} | ${escapeHtml(finding.service)}</small>
        </div>
        <button class="button danger" type="button" data-report-finding="${escapeHtml(finding.id)}">
          <span class="material-symbols-outlined" aria-hidden="true">assignment</span>Report
        </button>
      </article>
    `).join("");
  }

  function initPortScanner() {
    const params = new URLSearchParams(window.location.search);
    const requestedIP = params.get("ip");
    const scan = readJSON(STORAGE_SCAN, null);
    const storedHost = requestedIP && scan?.hosts?.find((host) => host.ip === requestedIP);
    const fallbackIP = requestedIP || storedHost?.ip || "127.0.0.1";

    const state = {
      ip: fallbackIP,
      scanType: scan?.scanType || "Standard (T3)",
      portMode: scan?.portMode || (scan?.portRange && scan.portRange !== COMMON_PORTS_100 ? "custom" : "top100"),
      portRange: scan?.portRange || COMMON_PORTS_100,
      ports: storedHost?.ports || [],
      openPorts: storedHost?.openPorts || [],
      findings: storedHost?.alerts || [],
      raw: storedHost?.raw || "",
      latency: storedHost?.latency || "-",
      os: storedHost?.os || "Unknown",
      mac: storedHost?.mac || "--",
      status: storedHost ? storedHost.status : "Ready"
    };

    $("#targetIp") && ($("#targetIp").value = state.ip);
    $("#targetPortMode") && ($("#targetPortMode").value = state.portMode);
    $("#targetPortRange") && ($("#targetPortRange").value = state.portMode === "custom" ? state.portRange : "1-1024");
    $("#targetScanType") && ($("#targetScanType").value = state.scanType);
    setupPortModeControl("targetPortMode", "targetPortRange");
    renderPortState(state);

    $("#singlePortForm")?.addEventListener("submit", async (event) => {
      event.preventDefault();
      await runSinglePortScan(state);
    });

    $("#checkFindingsBtn")?.addEventListener("click", () => {
      state.findings = buildFindingsFromPorts(state);
      savePortState(state);
      renderPortState(state);
      showToast(state.findings.length ? "warn" : "good", "Vulnerability check complete", `${state.findings.length} non-public open ports flagged.`);
    });

    $("#portFilter")?.addEventListener("input", () => renderPortState(state));
    $("#exportHostBtn")?.addEventListener("click", () => downloadJSON(`sentinel-host-${state.ip}.json`, state));
    $("#rawOutputBtn")?.addEventListener("click", () => {
      const box = $("#rawPortOutput");
      if (box) box.hidden = !box.hidden;
    });

    document.addEventListener("click", (event) => {
      const report = event.target.closest("[data-port-report]");
      if (!report) return;
      const finding = state.findings.find((item) => item.id === report.dataset.portReport);
      if (finding) {
        writeJSON(STORAGE_FINDING, finding);
        window.location.href = "Vulnerabilities_page.html";
      }
    });
  }

  async function runSinglePortScan(state) {
    state.ip = ($("#targetIp")?.value || state.ip).trim();
    state.portMode = ($("#targetPortMode")?.value || "top100").trim();
    state.portRange = selectedPortRange("targetPortMode", "targetPortRange");
    state.scanType = ($("#targetScanType")?.value || state.scanType).trim();

    if (!isIPv4(state.ip) && !state.ip) {
      showToast("bad", "Missing target", "Enter a target IPv4 address.");
      return;
    }

    const button = $("#runPortScanBtn");
    button && (button.disabled = true);
    state.status = "Scanning";
    renderPortState(state);

    try {
      const data = await scanPorts(state.ip, state.scanType, state.portRange);
      state.raw = data.output || "";
      state.ports = parsePortOutput(state.raw, state.ip);
      state.openPorts = state.ports.filter((port) => port.state === "open");
      state.findings = buildFindingsFromPorts(state);
      state.latency = parseLatency(state.raw);
      state.mac = parseMac(state.raw);
      state.os = parseOS(state.raw);
      state.status = "Complete";
      state.scannedAt = new Date().toISOString();
      savePortState(state);
      renderPortState(state);
      showToast("good", "Port scan complete", `${state.openPorts.length} open ports found.`);
    } catch (error) {
      state.status = "Error";
      state.error = error.message;
      renderPortState(state);
      showToast("bad", "Port scan failed", error.message);
    } finally {
      button && (button.disabled = false);
    }
  }

  function renderPortState(state) {
    setText("#portPageTarget", state.ip || "No target");
    setText("#portPageStatus", state.status || "Ready");
    setText("#portMetricOpen", state.openPorts?.length || 0);
    setText("#portMetricAlerts", state.findings?.length || 0);
    setText("#portMetricLatency", state.latency || "-");
    setText("#portMetricOS", state.os || "Unknown");
    setText("#portMetricMAC", state.mac || "--");
    setText("#rawPortOutput", state.raw || "No raw scanner output yet.");

    renderPortRows(state);
    renderFindingRows(state.findings || []);
  }

  function renderPortRows(state) {
    const body = $("#portRows");
    if (!body) return;
    const filter = ($("#portFilter")?.value || "").trim().toLowerCase();
    const ports = (state.ports || []).filter((port) => {
      const text = `${port.port} ${port.protocol} ${port.service} ${port.state}`.toLowerCase();
      return !filter || text.includes(filter);
    });

    if (!ports.length) {
      body.innerHTML = rowEmpty(5, "Run a port scan to populate this table.");
      return;
    }

    body.innerHTML = ports.map((port) => `
      <tr>
        <td class="mono">${escapeHtml(port.port)}</td>
        <td class="mono">${escapeHtml(port.protocol || "tcp")}</td>
        <td>${escapeHtml(port.service || serviceForPort(port.port))}</td>
        <td><span class="pill ${port.state === "open" ? "open" : port.state === "filtered" ? "warn" : "neutral"}">${escapeHtml(port.state)}</span></td>
        <td>${port.state === "open" && !PUBLIC_PORTS.has(String(port.port)) ? '<span class="pill bad">Alert</span>' : '<span class="pill neutral">None</span>'}</td>
      </tr>
    `).join("");
  }

  function renderFindingRows(findings) {
    const body = $("#findingRows");
    if (!body) return;

    if (!findings.length) {
      body.innerHTML = rowEmpty(5, "Open non-public ports will appear here after vulnerability check.");
      return;
    }

    body.innerHTML = findings.map((finding) => `
      <tr>
        <td class="mono">${escapeHtml(finding.port)}</td>
        <td>${escapeHtml(finding.service)}</td>
        <td><span class="pill ${riskClass(finding.risk)}">${escapeHtml(finding.risk)}</span></td>
        <td>${escapeHtml(finding.title)}</td>
        <td><button class="button danger" type="button" data-port-report="${escapeHtml(finding.id)}"><span class="material-symbols-outlined" aria-hidden="true">assignment</span>Report</button></td>
      </tr>
    `).join("");
  }

  function initReport() {
    const finding = readJSON(STORAGE_FINDING, null) || findFindingFromQuery() || defaultFinding();
    writeJSON(STORAGE_FINDING, finding);
    renderReport(finding);

    $("#closeReportBtn")?.addEventListener("click", () => {
      if (finding.ip) {
        window.location.href = `PortScanner.html?ip=${encodeURIComponent(finding.ip)}`;
      } else {
        window.location.href = "PortScanner.html";
      }
    });

    $("#printReportBtn")?.addEventListener("click", () => window.print());
    $("#exportReportBtn")?.addEventListener("click", () => downloadJSON(`sentinel-finding-${finding.ip || "host"}-${finding.port || "port"}.json`, finding));
    $("#generateAiReportBtn")?.addEventListener("click", () => generateAiReport(finding));
    $("#copyAiReportBtn")?.addEventListener("click", () => copyText($("#aiReportText")?.textContent || ""));
    $("#generateScriptBtn")?.addEventListener("click", () => {
      const script = remediationScript(finding);
      const scriptBox = $("#scriptBox");
      const output = $("#scriptOutput");
      if (output) output.value = script;
      scriptBox?.classList.add("open");
      copyText(script, false);
      showToast("good", "Remediation draft generated", "Review the draft before running it on any host.");
    });
    $("#copyScriptBtn")?.addEventListener("click", () => copyText($("#scriptOutput")?.value || ""));
  }

  function renderReport(finding) {
    const service = finding.service || serviceForPort(finding.port);
    const risk = finding.risk || "Unknown";
    const cvss = finding.cvss || "N/A";
    const detectedAt = formatDateTime(finding.detectedAt);
    const exposure = exposureLabel(finding);

    setText("#reportTitle", finding.title || "Vulnerability Analysis");
    setText("#reportSubtitle", `${finding.ip || "Unknown host"}:${finding.port || "?"} | ${finding.protocol || "tcp"} | ${service}`);
    setText("#reportRisk", risk);
    setText("#reportSeverity", severityLabel(risk));
    setText("#briefSummaryText", buildHeroBrief(finding));
    setText("#nextActionText", recommendedAction(finding));
    setText("#summaryText", buildBriefSummary(finding));
    setText("#cvssValue", String(cvss));
    setText("#cweValue", finding.cwe || "Not mapped");
    setText("#serviceValue", service);
    setText("#hostValue", finding.ip || "Unknown");
    setText("#portValue", finding.port || "Unknown");
    setText("#protocolValue", finding.protocol || "tcp");
    setText("#stateValue", finding.state || "open");
    setText("#detectedVia", finding.detectedVia || "SENTINEL port scan");
    setText("#reportId", finding.id || "SN-LOCAL");
    setText("#reportLatency", finding.latency || "-");
    setText("#snapshotHost", finding.ip || "Unknown");
    setText("#snapshotPort", finding.port || "Unknown");
    setText("#snapshotService", service);
    setText("#snapshotCvss", String(cvss));
    setText("#snapshotExposure", exposure);
    setText("#snapshotDetected", detectedAt);

    const riskBadge = $("#reportRisk");
    if (riskBadge) riskBadge.className = `pill ${riskClass(risk)}`;

    const cvssBar = $("#cvssBar");
    if (cvssBar) cvssBar.style.width = Number(finding.cvss) ? `${Math.min(100, Number(finding.cvss) * 10)}%` : "0%";

    renderTakeaways("#summaryTakeaways", buildSummaryTakeaways(finding));
    renderList("#impactList", finding.impact || []);
    renderSteps("#remediationList", finding.remediation || []);
    renderReferences(finding);
    renderAiReport(finding.aiAnalysis || "");
    renderAiStatus(finding);
  }

  function buildHeroBrief(finding) {
    const hostPort = `${finding.ip || "unknown host"}:${finding.port || "unknown port"}`;
    const service = finding.service || serviceForPort(finding.port);
    return `${hostPort} is accepting ${service} traffic on a port that is not treated as public web exposure by this tool. Treat it as an exposed attack-surface item until the owner confirms it is required and access-controlled.`;
  }

  function buildBriefSummary(finding) {
    const hostPort = `${finding.ip || "the host"}:${finding.port || "unknown"}`;
    const service = finding.service || serviceForPort(finding.port);
    const risk = (finding.risk || "Unknown").toLowerCase();
    const baseSummary = finding.summary || "A non-public service is reachable and should be validated against the approved exposure list.";
    const cvssText = finding.cvss ? `The local CVSS-style triage estimate is ${finding.cvss}, so this should be handled as a ${risk} priority item until reviewed.` : "No CVSS estimate is available, so priority should be based on exposure, business need, and service sensitivity.";

    return `${baseSummary} The scanner observed ${service} on ${hostPort} over ${finding.protocol || "tcp"} and marked the service as ${finding.state || "open"}. Because this is not port 80 or 443, the service is not part of the default public web allowance and should have a documented business reason, ownership, and network allowlist. ${cvssText} This report does not prove exploitation or compromise; it shows reachable attack surface that should be validated, restricted where possible, and re-scanned after remediation.`;
  }

  function buildSummaryTakeaways(finding) {
    const service = finding.service || serviceForPort(finding.port);
    const hostPort = `${finding.ip || "host"}:${finding.port || "port"}`;
    const remediation = finding.remediation?.[0] || "Confirm whether this exposure is required and restrict it to trusted networks.";

    return [
      `Finding: ${service} is reachable on ${hostPort}.`,
      `Concern: the port is outside the allowed public web baseline of 80 and 443.`,
      `First action: ${remediation}`,
      "Evidence limit: scanner reachability is confirmed, but exploitation and compromise are not implied."
    ];
  }

  function recommendedAction(finding) {
    if (PUBLIC_PORTS.has(String(finding.port))) {
      return "Confirm the web service is expected, patched, and monitored.";
    }
    if (String(finding.risk || "").toLowerCase().includes("critical")) {
      return "Restrict exposure immediately, validate ownership, and review logs for suspicious access.";
    }
    if (String(finding.risk || "").toLowerCase().includes("high")) {
      return "Prioritize remediation: approve the exposure formally or limit it to trusted source networks.";
    }
    return "Validate the business need, check hardening, and reduce network exposure where possible.";
  }

  function exposureLabel(finding) {
    return PUBLIC_PORTS.has(String(finding.port)) ? "Public web" : "Non-public port";
  }

  function renderTakeaways(selector, items) {
    const root = $(selector);
    if (!root) return;
    root.innerHTML = (items.length ? items : ["No key takeaways available."])
      .map((item) => `
        <li>
          <span class="material-symbols-outlined" aria-hidden="true">check_circle</span>
          <span>${escapeHtml(item)}</span>
        </li>
      `).join("");
  }

  function renderList(selector, items) {
    const root = $(selector);
    if (!root) return;
    root.innerHTML = (items.length ? items : ["No item available."])
      .map((item) => `<li>${escapeHtml(item)}</li>`)
      .join("");
  }

  function renderSteps(selector, items) {
    const root = $(selector);
    if (!root) return;
    root.innerHTML = (items.length ? items : ["Review the exposed service and apply compensating controls."])
      .map((item) => `<li>${escapeHtml(item)}</li>`)
      .join("");
  }

  function renderReferences(finding) {
    const root = $("#referenceList");
    if (!root) return;
    const refs = [finding.cwe, `Port ${finding.port}`, finding.service].filter(Boolean);
    root.innerHTML = refs.map((ref) => `<li><span class="material-symbols-outlined" aria-hidden="true">link</span>${escapeHtml(ref)}</li>`).join("");
  }

  async function generateAiReport(finding) {
    const button = $("#generateAiReportBtn");
    button && (button.disabled = true);
    setText("#aiReportStatus", "Generating analyst context...");
    setAiStatus("info", "Generating", "Trying the configured local AI engine.");
    renderAiReport("Generating AI analysis...");

    const prompt = buildAiReportPrompt(finding);

    const controller = new AbortController();
    const timeout = window.setTimeout(() => controller.abort(), 45000);

    try {
      const data = await callApi("/api/ai", { prompt }, controller.signal);
      const analysis = normalizeAiReply(data.reply || data.output || "");
      if (!analysis) throw new Error("AI returned an empty analysis.");

      finding.aiAnalysis = analysis;
      finding.aiGeneratedAt = new Date().toISOString();
      writeJSON(STORAGE_FINDING, finding);
      renderAiReport(analysis);
      setText("#aiReportStatus", `Generated ${new Date(finding.aiGeneratedAt).toLocaleString()}`);
      setAiStatus("good", "AI generated", "Generated by the configured local model.");
      showToast("good", "AI analysis generated", "The report now includes expanded analyst context.");
    } catch (error) {
      const fallback = offlineAiReport(finding);
      finding.aiAnalysis = fallback;
      finding.aiGeneratedAt = new Date().toISOString();
      finding.aiFallbackReason = error.name === "AbortError" ? "AI request timed out." : error.message;
      writeJSON(STORAGE_FINDING, finding);
      renderAiReport(fallback);
      setText("#aiReportStatus", "Generated local brief from scanner evidence");
      setAiStatus("warn", "Local brief", "Local AI is not connected. Start LM Studio on port 1234 or set SENTINEL_AI_URL before starting the API.");
      showToast("good", "Local brief generated", "The report used scanner evidence because no local AI engine answered.");
    } finally {
      window.clearTimeout(timeout);
      button && (button.disabled = false);
    }
  }

  function buildAiReportPrompt(finding) {
    return [
      "You are a cybersecurity analyst writing a clear vulnerability report enhancement for a non-expert reader.",
      "Use only the finding data provided. Do not invent CVEs, exploit evidence, hostnames, credentials, or proof of compromise.",
      "Write the Executive Summary as 4-5 sentences. Keep the rest concise, practical, and easy to understand.",
      "Return plain text with these exact section headings:",
      "Executive Summary",
      "Why It Matters",
      "Likely Attack Path",
      "Validation Steps",
      "Prioritized Remediation",
      "Residual Risk",
      "",
      "Finding data:",
      JSON.stringify({
        title: finding.title,
        host: finding.ip,
        port: finding.port,
        protocol: finding.protocol,
        service: finding.service,
        state: finding.state,
        risk: finding.risk,
        cvss: finding.cvss,
        cwe: finding.cwe,
        summary: finding.summary,
        impact: finding.impact,
        remediation: finding.remediation,
        detectedVia: finding.detectedVia,
        detectedAt: finding.detectedAt,
        portRange: finding.portRange,
        rawSnippet: finding.rawSnippet
      }, null, 2)
    ].join("\n");
  }

  function offlineAiReport(finding) {
    const service = finding.service || serviceForPort(finding.port);
    const hostPort = `${finding.ip || "the host"}:${finding.port || "unknown"}`;
    const remediation = finding.remediation?.length ? finding.remediation : [
      "Confirm business ownership and exposure requirements.",
      "Restrict access to trusted source networks.",
      "Patch and harden the exposed service."
    ];
    const impact = finding.impact?.length ? finding.impact : [
      "The exposed service can be fingerprinted remotely.",
      "Weak authentication or unpatched software may turn the exposure into an entry point."
    ];

    return [
      "Executive Summary",
      `${finding.title || "An exposed service"} was identified on ${hostPort}. The service is mapped as ${service} and is not part of the default public web allowance of ports 80 and 443. That means the exposure should be treated as an attack-surface item until the asset owner confirms why it needs to be reachable. The scan result does not prove compromise, but it does show that a remote user from the scanned network path can reach the service. The safest next step is to confirm ownership, validate whether the exposure is approved, restrict access to trusted sources, and re-scan after changes.`,
      "",
      "Why It Matters",
      impact.map((item) => `- ${item}`).join("\n"),
      "",
      "Likely Attack Path",
      `- An attacker discovers ${hostPort} during network reconnaissance.`,
      `- The attacker fingerprints ${service} to identify version, authentication behavior, and exposed functionality.`,
      "- If access controls, credentials, or patching are weak, the service can become a foothold or data exposure path.",
      "",
      "Validation Steps",
      `- Confirm whether ${hostPort} is intentionally reachable from this network path.`,
      `- Re-scan the host and verify the service banner or protocol behavior for port ${finding.port}.`,
      "- Check firewall, security group, and host-based allowlist rules.",
      "- Review service logs for unexpected authentication attempts or scanning activity.",
      "",
      "Prioritized Remediation",
      remediation.map((item, index) => `${index + 1}. ${item}`).join("\n"),
      "",
      "Residual Risk",
      "After remediation, re-scan the host from the same network path and keep monitoring for the port reopening through deployment or firewall drift."
    ].join("\n");
  }

  function renderAiReport(text) {
    const root = $("#aiReportText");
    if (!root) return;
    const normalized = normalizeAiReply(text);
    if (!normalized) {
      root.classList.add("empty");
      root.textContent = "No AI analysis generated yet.";
      return;
    }

    root.classList.remove("empty");
    const headings = new Set([
      "Executive Summary",
      "Why It Matters",
      "Likely Attack Path",
      "Validation Steps",
      "Prioritized Remediation",
      "Residual Risk"
    ]);
    root.innerHTML = normalized.split("\n").map((line) => {
      const clean = line.trim();
      if (!clean) return "";
      if (headings.has(clean)) return `<h3>${escapeHtml(clean)}</h3>`;
      if (/^[-*]\s+/.test(clean)) return `<p class="ai-bullet">${escapeHtml(clean.replace(/^[-*]\s+/, ""))}</p>`;
      if (/^\d+\.\s+/.test(clean)) return `<p class="ai-bullet numbered">${escapeHtml(clean.replace(/^\d+\.\s+/, ""))}</p>`;
      return `<p>${escapeHtml(clean)}</p>`;
    }).join("");
  }

  function renderAiStatus(finding) {
    if (!finding.aiAnalysis) {
      setAiStatus("neutral", "Not generated", "Start a local AI server to generate model-written analysis, or use the built-in local brief.");
      setText("#aiReportStatus", "Generate analyst context from the current finding");
      return;
    }

    if (finding.aiFallbackReason) {
      setAiStatus("warn", "Local brief", "Generated from scanner evidence because no local AI engine answered.");
      setText("#aiReportStatus", `Generated local brief ${formatDateTime(finding.aiGeneratedAt)}`);
      return;
    }

    setAiStatus("good", "AI generated", "Generated by the configured local model.");
    setText("#aiReportStatus", `Generated ${formatDateTime(finding.aiGeneratedAt)}`);
  }

  function setAiStatus(kind, label, hint) {
    const badge = $("#aiModeBadge");
    if (badge) {
      badge.className = `pill ${kind || "neutral"}`;
      badge.textContent = label;
    }
    setText("#aiProviderHint", hint);
  }

  function normalizeAiReply(text) {
    return String(text || "")
      .replace(/\r\n/g, "\n")
      .replace(/\n{3,}/g, "\n\n")
      .trim();
  }

  function setupTargetModeControl() {
    const mode = $("#targetMode");
    const input = $("#targetInput");
    const label = $("#targetInputLabel");
    if (!mode || !input || !label) return;

    const sync = () => {
      const isCIDR = mode.value === "cidr";
      label.textContent = isCIDR ? "CIDR" : "ASN";
      input.placeholder = isCIDR ? "192.168.1.0/24 or 10.0.0.0/24,10.0.1.0/24" : "AS32934";

      if (isCIDR) {
        if (looksCIDRList(input.value)) input.dataset.cidrValue = input.value;
        input.dataset.asnValue = input.value && looksASN(input.value) ? input.value : (input.dataset.asnValue || "AS32934");
        input.value = input.dataset.cidrValue || "192.168.1.0/24";
      } else {
        if (looksASN(input.value)) input.dataset.asnValue = input.value;
        input.dataset.cidrValue = input.value && looksCIDRList(input.value) ? input.value : (input.dataset.cidrValue || "192.168.1.0/24");
        input.value = input.dataset.asnValue || "AS32934";
      }
    };

    input.addEventListener("input", () => {
      if (mode.value === "cidr") {
        input.dataset.cidrValue = input.value;
      } else {
        input.dataset.asnValue = input.value;
      }
    });
    mode.addEventListener("change", sync);
    sync();
  }

  function setupPortModeControl(modeId, rangeId) {
    const mode = $(`#${modeId}`);
    const range = $(`#${rangeId}`);
    if (!mode || !range) return;

    const sync = (shouldFocus = false) => {
      const isTop100 = mode.value === "top100";
      range.disabled = isTop100;
      if (isTop100) {
        range.dataset.customValue = range.value && range.value !== "Top 100 common ports" ? range.value : (range.dataset.customValue || "1-1024");
        range.value = "Top 100 common ports";
      } else {
        range.value = range.dataset.customValue || "1-1024";
        if (shouldFocus) range.focus();
      }
    };

    range.addEventListener("input", () => {
      if (mode.value === "custom") {
        range.dataset.customValue = range.value;
      }
    });
    mode.addEventListener("change", () => sync(true));
    sync();
  }

  function selectedPortRange(modeId, rangeId) {
    const mode = $(`#${modeId}`)?.value || "top100";
    if (mode === "top100") return COMMON_PORTS_100;
    return ($(`#${rangeId}`)?.value || "1-1024").trim() || "1-1024";
  }

  function displayPortRange(mode, range) {
    if (mode === "top100" || range === COMMON_PORTS_100) return "Top 100 common ports";
    return range || "Custom ports";
  }

  function setStages(doneStages) {
    const done = new Set(doneStages);
    $$(".stage").forEach((stage) => {
      const key = stage.dataset.stage;
      stage.classList.toggle("done", done.has(key));
      stage.classList.toggle("active", key === doneStages[doneStages.length - 1]);
    });
  }

  function setProgress(value) {
    const bar = $("#huntProgressBar");
    if (bar) bar.style.width = `${Math.max(0, Math.min(100, value))}%`;
  }

  function toggleHomeRunning(isRunning) {
    $("#startScanBtn") && ($("#startScanBtn").disabled = isRunning);
    $("#stopScanBtn") && ($("#stopScanBtn").disabled = !isRunning);
  }

  function extractCIDRs(discovery) {
    const direct = Array.isArray(discovery.cidrs) ? discovery.cidrs : [];
    const fromOutput = parseLines(discovery.output || "").filter((line) => line.includes("/") && line.includes("."));
    return unique([...direct, ...fromOutput]);
  }

  function extractIPs(discovery, cidrs, maxHosts) {
    const direct = Array.isArray(discovery.ips) ? discovery.ips : [];
    const fromOutput = parseLines(discovery.output || "").filter(isIPv4);
    const ips = unique([...direct, ...fromOutput]);
    if (ips.length) return maxHosts > 0 ? ips.slice(0, maxHosts) : ips;
    return expandCIDRs(cidrs, maxHosts);
  }

  function expandCIDRs(cidrs, maxHosts) {
    const out = [];
    for (const cidr of cidrs) {
      const expanded = expandCIDR(cidr, maxHosts > 0 ? maxHosts - out.length : 0);
      out.push(...expanded);
      if (maxHosts > 0 && out.length >= maxHosts) break;
    }
    return unique(out);
  }

  function expandCIDR(cidr, limit) {
    const match = String(cidr).trim().match(/^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/);
    if (!match) return [];
    const base = ipv4ToInt(match[1]);
    const prefix = Number(match[2]);
    if (base == null || prefix < 0 || prefix > 32) return [];
    const size = 2 ** (32 - prefix);
    const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0;
    const start = base & mask;
    const count = limit > 0 ? Math.min(size, limit) : size;
    const ips = [];
    for (let i = 0; i < count; i += 1) ips.push(intToIPv4((start + i) >>> 0));
    return ips;
  }

  function ipv4ToInt(ip) {
    const parts = String(ip).split(".").map(Number);
    if (parts.length !== 4 || parts.some((part) => Number.isNaN(part) || part < 0 || part > 255)) return null;
    return (((parts[0] << 24) >>> 0) + (parts[1] << 16) + (parts[2] << 8) + parts[3]) >>> 0;
  }

  function intToIPv4(num) {
    return [
      (num >>> 24) & 255,
      (num >>> 16) & 255,
      (num >>> 8) & 255,
      num & 255
    ].join(".");
  }

  async function scanPorts(ip, scanType, portRange, signal) {
    return callApi("/portScanner", { ip, ScanType: scanType, PortRange: portRange }, signal);
  }

  async function callApi(path, payload, signal) {
    const response = await fetch(`${apiBase()}${path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
      signal
    });

    const text = await response.text();
    let data = {};
    try {
      data = text ? JSON.parse(text) : {};
    } catch (error) {
      throw new Error(text || "Server returned a non-JSON response.");
    }

    if (!response.ok || data.error) {
      const detail = data.error || text || `HTTP ${response.status}`;
      const output = data.output ? ` ${truncate(data.output, 260)}` : "";
      throw new Error(`${detail}${output}`);
    }

    return data;
  }

  function parsePortOutput(text, fallbackHost) {
    const ports = [];
    const seen = new Set();
    const lines = String(text || "").split(/\r?\n/);
    let inNmapTable = false;

    for (let rawLine of lines) {
      const line = rawLine.trim();
      if (!line) {
        inNmapTable = false;
        continue;
      }

      if (line.toUpperCase().startsWith("PORT")) {
        inNmapTable = true;
        continue;
      }

      const custom = line.match(/^([^\s:]+):(\d+)\s+OPEN\b/i);
      if (custom) {
        addPort({
          host: custom[1],
          port: custom[2],
          protocol: "tcp",
          state: "open",
          service: serviceForPort(custom[2])
        });
        continue;
      }

      if (inNmapTable) {
        const parts = line.split(/\s+/);
        const portProto = parts[0] || "";
        const state = (parts[1] || "").toLowerCase();
        const service = parts[2] || "";
        const match = portProto.match(/^(\d+)\/(\w+)$/);
        if (match && state) {
          addPort({
            host: fallbackHost,
            port: match[1],
            protocol: match[2],
            state,
            service: service || serviceForPort(match[1]),
            version: parts.slice(3).join(" ")
          });
        }
      }
    }

    function addPort(port) {
      const key = `${port.host || fallbackHost}:${port.port}/${port.protocol}`;
      if (seen.has(key)) return;
      seen.add(key);
      ports.push(port);
    }

    return ports.sort((a, b) => Number(a.port) - Number(b.port));
  }

  function parseLatency(text) {
    const match = String(text || "").match(/Host is up\s+\(([^)]+)\)/i);
    return match ? match[1] : "-";
  }

  function parseMac(text) {
    const match = String(text || "").match(/MAC Address:\s+([0-9A-F:]{17})(?:\s+\(([^)]+)\))?/i);
    return match ? `${match[1]}${match[2] ? ` (${match[2]})` : ""}` : "--";
  }

  function parseOS(text) {
    const running = String(text || "").match(/Running:\s+(.+)/i);
    const details = String(text || "").match(/OS details:\s+(.+)/i);
    return (details?.[1] || running?.[1] || "Unknown").trim();
  }

  function formatDateTime(value) {
    if (!value) return "Local scan";
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return String(value);
    return date.toLocaleString();
  }

  function buildFindingsFromPorts(state) {
    return (state.openPorts || [])
      .filter((port) => !PUBLIC_PORTS.has(String(port.port)))
      .map((port) => findingFromPort(state.ip, port, state));
  }

  function flattenAlerts(hosts) {
    return hosts.flatMap((host) => host.alerts || []);
  }

  function findingFromPort(ip, port, context = {}) {
    const meta = PORT_CATALOG[String(port.port)] || genericMeta(port);
    return {
      id: `SN-${ip}-${port.port}-${Date.now()}-${Math.random().toString(16).slice(2, 8)}`,
      ip,
      asn: context.asn || "",
      port: String(port.port),
      protocol: port.protocol || "tcp",
      service: port.service || meta.service || serviceForPort(port.port),
      state: port.state || "open",
      title: meta.title,
      risk: meta.risk,
      cvss: meta.cvss,
      cwe: meta.cwe,
      summary: meta.summary,
      impact: meta.impact,
      remediation: meta.remediation,
      latency: context.latency || "-",
      detectedVia: "SENTINEL port scan",
      detectedAt: new Date().toISOString(),
      portRange: context.portRange || "",
      rawSnippet: truncate(context.raw || "", 1200)
    };
  }

  function genericMeta(port) {
    const service = port.service || serviceForPort(port.port);
    return {
      service,
      title: `Open ${service} service on port ${port.port}`,
      risk: "Medium",
      cvss: 5.3,
      cwe: "CWE-200",
      summary: "A non-public service is reachable and should be validated against the approved exposure list.",
      impact: [
        "The service can be fingerprinted from the scanned network path.",
        "If authentication or patching is weak, the exposed service may become an entry point."
      ],
      remediation: [
        "Confirm that this port is intended to be reachable.",
        "Restrict the service to trusted networks where possible.",
        "Review service version, authentication, and logging."
      ]
    };
  }

  function defaultFinding() {
    return findingFromPort("127.0.0.1", {
      port: "21",
      protocol: "tcp",
      state: "open",
      service: "ftp"
    }, {});
  }

  function findFindingById(id) {
    const scan = readJSON(STORAGE_SCAN, null);
    return scan?.alerts?.find((finding) => finding.id === id) || null;
  }

  function findFindingFromQuery() {
    const params = new URLSearchParams(window.location.search);
    const ip = params.get("ip");
    const portNumber = params.get("port");
    if (!ip || !portNumber) return null;
    return findingFromPort(ip, {
      port: portNumber,
      protocol: "tcp",
      state: "open",
      service: serviceForPort(portNumber)
    }, {});
  }

  function savePortState(state) {
    const scan = readJSON(STORAGE_SCAN, emptyScan());
    const host = {
      ip: state.ip,
      status: state.status,
      ports: state.ports,
      openPorts: state.openPorts,
      alerts: state.findings,
      raw: state.raw,
      latency: state.latency,
      os: state.os,
      mac: state.mac,
      portMode: state.portMode,
      portRange: state.portRange
    };

    scan.hosts = scan.hosts || [];
    const index = scan.hosts.findIndex((item) => item.ip === state.ip);
    if (index >= 0) scan.hosts[index] = { ...scan.hosts[index], ...host };
    else scan.hosts.push(host);
    scan.alerts = flattenAlerts(scan.hosts);
    scan.status = scan.status || "Manual host scan";
    scan.portMode = state.portMode;
    scan.portRange = state.portRange;
    writeJSON(STORAGE_SCAN, scan);
  }

  function exportScan() {
    const scan = readJSON(STORAGE_SCAN, emptyScan());
    const name = String(scan.target || scan.asn || "workspace").replace(/[^a-z0-9_.-]+/gi, "_");
    downloadJSON(`sentinel-scan-${name}.json`, scan);
  }

  function remediationScript(finding) {
    const port = finding.port || "PORT";
    const service = finding.service || "service";
    const adminCidr = "10.0.0.0/8";

    if (port === "21" || service.includes("ftp")) {
      return [
        "# Review before running. Scope commands to the affected host.",
        `sudo ss -lntup | grep ':${port} '`,
        "sudo systemctl disable --now vsftpd || true",
        "sudo systemctl disable --now proftpd || true",
        `sudo ufw deny ${port}/tcp`,
        "# Migrate users to SFTP or FTPS and rotate FTP credentials."
      ].join("\n");
    }

    if (port === "22") {
      return [
        "# Restrict SSH to trusted administration networks.",
        `sudo ss -lntup | grep ':${port} '`,
        `sudo ufw allow from ${adminCidr} to any port ${port} proto tcp`,
        `sudo ufw deny ${port}/tcp`,
        "sudo sshd -t && sudo systemctl reload ssh || sudo systemctl reload sshd"
      ].join("\n");
    }

    return [
      "# Review before running. Replace ADMIN_CIDR with the approved source range.",
      `PORT=${port}`,
      "ADMIN_CIDR=10.0.0.0/8",
      "sudo ss -lntup | grep \":${PORT} \"",
      "sudo ufw allow from ${ADMIN_CIDR} to any port ${PORT} proto tcp",
      "sudo ufw deny ${PORT}/tcp",
      `# Validate ${service} authentication, patch level, and logs.`
    ].join("\n");
  }

  function openSettingsDialog() {
    const dialog = $("#settingsDialog");
    const input = $("#apiBaseInput");
    if (input) input.value = apiBase();
    dialog?.classList.add("open");
  }

  function closeSettingsDialog() {
    $("#settingsDialog")?.classList.remove("open");
  }

  function apiBase() {
    return (localStorage.getItem(STORAGE_API) || API_DEFAULT).replace(/\/+$/, "");
  }

  function showToast(kind, title, message) {
    const stack = $("#toastStack");
    if (!stack) return;

    const toast = document.createElement("div");
    toast.className = `toast ${kind || ""}`;
    const icon = kind === "bad" ? "error" : kind === "warn" ? "warning" : "check_circle";
    toast.innerHTML = `
      <span class="material-symbols-outlined" aria-hidden="true">${icon}</span>
      <div><strong>${escapeHtml(title)}</strong><p>${escapeHtml(message || "")}</p></div>
      <button class="icon-button" type="button" aria-label="Close notification"><span class="material-symbols-outlined" aria-hidden="true">close</span></button>
    `;
    toast.querySelector("button").addEventListener("click", () => toast.remove());
    stack.appendChild(toast);
    window.setTimeout(() => toast.remove(), 6200);
  }

  function downloadJSON(filename, value) {
    downloadText(filename, JSON.stringify(value, null, 2), "application/json");
  }

  function downloadText(filename, text, type = "text/plain") {
    const blob = new Blob([text], { type });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  }

  async function copyText(text, notify = true) {
    try {
      await navigator.clipboard.writeText(text);
      if (notify) showToast("good", "Copied", "Content copied to clipboard.");
    } catch (error) {
      if (notify) showToast("bad", "Copy failed", error.message);
    }
  }

  function emptyScan() {
    return {
      targetType: "asn",
      target: "",
      asn: "",
      status: "Ready",
      progress: 0,
      cidrs: [],
      ips: [],
      hosts: [],
      alerts: []
    };
  }

  function readJSON(key, fallback) {
    try {
      const value = localStorage.getItem(key);
      return value ? JSON.parse(value) : fallback;
    } catch (error) {
      return fallback;
    }
  }

  function writeJSON(key, value) {
    localStorage.setItem(key, JSON.stringify(value));
  }

  function serviceForPort(port) {
    return SERVICE_NAMES[String(port)] || "unknown";
  }

  function statusClass(status) {
    if (status === "Alert") return "bad";
    if (status === "Scanned" || status === "Complete") return "good";
    if (status === "Scanning") return "info";
    if (status === "Error") return "bad";
    return "neutral";
  }

  function riskClass(risk) {
    const normalized = String(risk || "").toLowerCase();
    if (normalized.includes("critical") || normalized.includes("high")) return "bad";
    if (normalized.includes("medium")) return "warn";
    return "info";
  }

  function severityLabel(risk) {
    const normalized = String(risk || "").toLowerCase();
    if (normalized.includes("critical")) return "Critical exposure";
    if (normalized.includes("high")) return "High risk exposure";
    if (normalized.includes("medium")) return "Review required";
    return "Informational";
  }

  function normalizeASN(value) {
    const clean = String(value || "").trim().toUpperCase();
    if (!clean) return "";
    return clean.startsWith("AS") ? clean : `AS${clean}`;
  }

  function looksASN(value) {
    return /^(AS)?\d+$/i.test(String(value || "").trim());
  }

  function looksCIDRList(value) {
    const cidrs = parseCIDRsFromText(value);
    return cidrs.length > 0;
  }

  function parseCIDRsFromText(value) {
    return unique(String(value || "")
      .split(/[,\s;]+/)
      .map((item) => item.trim())
      .filter(isIPv4CIDR));
  }

  function isIPv4CIDR(value) {
    const match = String(value || "").trim().match(/^(\d{1,3}(?:\.\d{1,3}){3})\/(\d{1,2})$/);
    if (!match) return false;
    const prefix = Number(match[2]);
    return ipv4ToInt(match[1]) !== null && prefix >= 0 && prefix <= 32;
  }

  function isIPv4(value) {
    const parts = String(value || "").trim().split(".");
    return parts.length === 4 && parts.every((part) => /^\d+$/.test(part) && Number(part) >= 0 && Number(part) <= 255);
  }

  function parsePositiveInt(value, fallback) {
    const parsed = Number.parseInt(value, 10);
    return Number.isFinite(parsed) && parsed >= 0 ? parsed : fallback;
  }

  function parseLines(text) {
    return String(text || "")
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);
  }

  function unique(items) {
    return Array.from(new Set(items.filter(Boolean)));
  }

  function setText(selector, value) {
    const node = $(selector);
    if (node) node.textContent = value;
  }

  function rowEmpty(colspan, message) {
    return `<tr><td colspan="${colspan}"><div class="empty-state">${escapeHtml(message)}</div></td></tr>`;
  }

  function truncate(text, length = 180) {
    const value = String(text || "");
    return value.length > length ? `${value.slice(0, length)}...` : value;
  }

  function escapeHtml(value) {
    return String(value ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#039;");
  }
})();
