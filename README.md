# kubecure — Kubernetes Security Scanner

Fast, offline security scanner for Kubernetes YAML manifests. Detects misconfigurations, privilege escalations, and policy violations before they reach the cluster.

## Installation

```bash
go install github.com/XunowID/kubecure@latest
```

Or clone and build:

```bash
git clone https://github.com/XunowID/kubecure.git
cd kubecure
make build
```

## Usage

```bash
# Scan a single file
kubecure scan -f deploy.yaml

# Scan an entire directory
kubecure scan -d ./manifests/

# Scan with severity filter
kubecure scan -d ./k8s/ --severity critical,high

# Output as JSON
kubecure scan -f deploy.yaml --output json

# Output as SARIF
kubecure scan -f deploy.yaml --output sarif

# List all available rules
kubecure list-rules

# Check manifest from stdin
cat deploy.yaml | kubecure check

# Fail CI on critical findings
kubecure scan -d ./manifests/ --fail-on critical,high
```

## Rules (15 total)

| # | Rule ID | Severity | Description |
|---|---------|----------|-------------|
| 1 | container-privileged | CRITICAL | Container runs in privileged mode |
| 2 | host-pid | HIGH | Pod uses host PID namespace |
| 3 | run-as-root | HIGH | Container may run as root |
| 4 | container-no-ports | MEDIUM | Container has no ports defined |
| 5 | no-resource-limits | MEDIUM | Container has no resource limits |
| 6 | plaintext-env-secret | HIGH | Environment variable may contain secrets |
| 7 | no-readiness-probe | MEDIUM | Container has no readiness probe |
| 8 | no-liveness-probe | LOW | Container has no liveness probe |
| 9 | no-resource-requests | MEDIUM | Container has no resource requests |
| 10 | single-replica | LOW | Deployment has only one replica |
| 11 | latest-tag | MEDIUM | Container uses latest tag |
| 12 | no-image-pull-policy | LOW | Container has no imagePullPolicy |
| 13 | deprecated-api-version | LOW | Resource uses deprecated API version |
| 14 | no-app-label | LOW | Resource missing 'app' label |
| 15 | no-tier-label | INFO | Resource missing 'tier' label |

## Output Formats

- **table** (default) — Colorized terminal output grouped by severity
- **json** — Structured JSON with summary statistics
- **sarif** — SARIF 2.1 format for CI integration

## Build Requirements

- Go 1.21+
- kubecure has no external runtime dependencies
