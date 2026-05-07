# SENTINEL Network Recon

SENTINEL is a local web-based reconnaissance dashboard backed by Go utilities. It helps turn an ASN or CIDR target into a list of hosts, scan those hosts for open ports, and generate local finding reports for exposed services.

The project also includes standalone command-line tools for ASN lookup, CIDR expansion, port scanning, and GitHub commit-history secret scanning.

## Features

- Browser UI for ASN and CIDR reconnaissance.
- ASN to IPv4 CIDR discovery.
- CIDR to IP address expansion with optional host limits.
- Single-host and multi-host port scanning.
- Automatic finding generation for notable exposed ports.
- Local report page with export and print actions.
- Optional local AI enrichment endpoint for report text.
- GitHub repository scanner for regex-based secret detection in commit patches.

## Repository Layout

| Path | Description |
| --- | --- |
| `HomePage.html` | Main reconnaissance dashboard. |
| `PortScanner.html` | Single-host port scanner page. |
| `Vulnerabilities_page.html` | Finding report page. |
| `sentinel.js` | Frontend application logic. |
| `sentinel.css` | Shared UI styles. |
| `GO_Server/` | Go HTTP API used by the frontend. |
| `asn2cidr/` | ASN-to-CIDR command-line tool. |
| `cidr2ips/` | CIDR-to-IP command-line tool. |
| `portScanner/` | Concurrent TCP/UDP port scanner. |
| `GithubScanner/ghscan/` | GitHub secret scanner. |
| `GithubScanner/regexes/` | Extra regex signature collections. |
| `Results/` | Local result files. |

## Requirements

- Go
- Git
- A local static file server for the HTML frontend
- Optional: `nmap`
- Optional: local OpenAI-compatible AI server

If `nmap` is installed, the backend uses it for port scans. If it is not installed, the backend falls back to the included Go port scanner.

## Run The Web App

From the project root, start the API server:

```powershell
go run .\GO_Server
```

The API listens on:

```text
http://localhost:8090
```

In a second terminal, serve the frontend:

```powershell
python -m http.server 8080
```

Open the dashboard:

```text
http://localhost:8080/HomePage.html
```

If you run the API on a different port, update the API base URL from the settings button in the UI.

## Web Workflow

1. Open `HomePage.html`.
2. Select `ASN` or `CIDR`.
3. Enter a target such as `AS32934` or `192.168.1.0/24`.
4. Choose the port set, scan profile, host limit, and scan concurrency.
5. Start the scan.
6. Review discovered CIDRs, hosts, open ports, and generated findings.
7. Open a finding to view, export, or print the report.

## API

### `POST /run`

Expands an ASN or CIDR input into IP addresses.

ASN request:

```json
{
  "targetType": "asn",
  "asn": "AS32934",
  "MaxHosts": 128
}
```

CIDR request:

```json
{
  "targetType": "cidr",
  "cidr": "192.168.1.0/30",
  "MaxHosts": 10
}
```

### `POST /portScanner`

Scans one host.

```json
{
  "ip": "127.0.0.1",
  "ScanType": "Standard (T3)",
  "PortRange": "1-1024"
}
```

Supported scan profile values:

- `Standard (T3)`
- `Aggressive (T4)`
- `Stealth (T1)`

### `POST /api/ai`

Sends report context to a local AI service.

```json
{
  "prompt": "Summarize the risk for this exposed service."
}
```

Optional environment variables:

| Variable | Default |
| --- | --- |
| `SENTINEL_AI_URL` | `http://127.0.0.1:1234` |
| `SENTINEL_AI_MODEL` | `google/gemma-4-e4b` |

The server first tries an OpenAI-compatible `/v1/chat/completions` endpoint, then tries `/api/v1/chat`.

## Command-Line Usage

### ASN To CIDR

```powershell
cd .\asn2cidr
go run . -asn AS32934
```

Read ASNs from standard input:

```powershell
"AS32934" | go run . -stdin
```

Use a custom timeout or whois server:

```powershell
go run . -asn AS32934 -timeout 20s -server whois.radb.net:43
```

### CIDR To IPs

```powershell
cd .\cidr2ips
"192.168.1.0/30" | go run .
```

Limit the number of emitted IPs:

```powershell
Get-Content .\list.txt | go run . -limit 100
```

### Port Scanner

```powershell
cd .\portScanner
go run . -host 127.0.0.1
```

Scan selected ports:

```powershell
go run . -host 127.0.0.1 -ports 22,80,443,8000-8100
```

Scan hosts from a file:

```powershell
go run . -host-file .\subs.txt -host-threads 20 -threads 100 -output-file .\ports.txt
```

## GitHub Secret Scanner

The scanner in `GithubScanner/ghscan` clones repositories, reads commit patches, applies regex signatures, and writes a JSON report when matches are found.

Scan one public repository:

```powershell
cd .\GithubScanner\ghscan
go run . -repo owner/repo -regexes .\regexes.yaml -out report.json
```

Scan several repositories:

```powershell
go run . -repo owner/repo1,owner/repo2 -out report.json
```

Scan an organization:

```powershell
$env:GITHUB_TOKEN = "your_token_here"
go run . -org example-org -out report.json
```

A token is required for organization scans because the tool lists repositories through the GitHub API. Public repository scans can run without a token.

## Build

Build the backend:

```powershell
go build -o Server.exe .\GO_Server
```

Build the port scanner:

```powershell
go build -o portScanner.exe .\portScanner
```

Build the GitHub scanner:

```powershell
cd .\GithubScanner\ghscan
go build -o ghscan.exe .
```

## Notes

- Frontend scan state is stored locally in the browser.
- ASN lookup uses RADB whois from the CLI tool. The backend also has a RIPEstat fallback.
- Large CIDR ranges can produce many hosts; use `MaxHosts` or the UI host limit while testing.
- Port scanning should only be performed against systems you are allowed to assess.

## Responsible Use

SENTINEL is intended for owned environments, labs, and approved security assessments. Do not use it against third-party systems without clear authorization.
