# HNG Anomaly Detection Engine

A real-time HTTP traffic anomaly detection and DDoS mitigation daemon built in Go, deployed alongside a Nextcloud instance protected by Nginx.

---

## Live Deployment

| | |
|---|---|
| **Server IP** | `YOUR_EC2_PUBLIC_IP` |
| **Metrics Dashboard** | `http://dashboard.yourdomain.com` |

> Both are live and running during the grading window.

---

## GitHub Repository

[https://github.com/yourusername/yourrepo](https://github.com/yourusername/yourrepo)

---

## Language Choice

This project is written in **Go**.

Go was chosen for several reasons specific to this task:

- **Goroutines** make it trivial to run the log tailer, baseline calculator, detector, unbanner, and dashboard server all concurrently without callback hell or async/await complexity.
- **Channels** provide a clean, safe way to pass parsed log entries from the monitor to the detector without shared memory bugs.
- **No runtime dependency** — Go compiles to a single static binary. The final Docker image is tiny and starts in milliseconds.
- **Standard library** covers everything needed — HTTP server, JSON parsing, file I/O, os/exec for iptables — no external frameworks required.
- **Low memory footprint** — important for a daemon that runs continuously alongside other services on the same VPS.

---

## How the Sliding Window Works

Two sliding windows are maintained simultaneously — one global, one per IP address.

Each window is a slice of timestamped log entries acting as a deque (double-ended queue). A `TimestampedEntry` wraps each parsed log line with the time it was received by the daemon.

**Eviction logic:**

Every time a new request arrives, it is appended to the back of the relevant window. Before counting the window size, entries are evicted from the front using this logic:

```go
func evictOld(entries []TimestampedEntry, windowSecs int) []TimestampedEntry {
    cutoff := time.Now().Add(-time.Duration(windowSecs) * time.Second)
    i := 0
    for i < len(entries) && entries[i].CreatedAt.Before(cutoff) {
        i++
    }
    return entries[i:]
}
```

Starting from the front of the slice, any entry whose timestamp is older than 60 seconds is discarded. Because entries are always appended in chronological order, as soon as an entry is within the window all subsequent entries will be too — so the loop stops early. The remaining slice is the live window.

The length of the window after eviction is the current request rate for that IP or globally. No counters, no buckets — just the actual count of requests seen in the last 60 seconds.

---

## How the Baseline Works

The baseline answers one question: what does normal traffic look like right now?

**Window size:**
A rolling buffer stores per-second global request counts for the last 30 minutes (1800 samples). Every second the current global req/s is appended and the buffer is trimmed to stay within 1800 entries.

**Hourly slots:**
Alongside the 30-minute buffer, counts are also stored in per-hour slots keyed by the current hour of the day (0–23). This gives the baseline time-of-day awareness — 3am traffic patterns are kept separate from peak afternoon traffic.

**Recalculation interval:**
Every 60 seconds the baseline recalculates mean and standard deviation. If the current hour's slot has at least 300 samples it uses that preferentially — it is more representative of current conditions. Otherwise it falls back to the full 30-minute buffer.

**Floor values:**
After calculation, both mean and stddev are floored at `1.0`:

```go
if stddev < 1.0 {
    stddev = 1.0
}
if mean < 1.0 {
    mean = 1.0
}
```

This prevents division by zero and avoids false positives during startup when very little traffic has been seen. The baseline will not fire anomaly alerts until it has enough data to be meaningful.

Every recalculation is written to the audit log so you can observe the baseline evolving over time.

---

## Detection Logic

An IP or global rate is flagged as anomalous if either condition fires:

1. **Z-score check** — `(current_rate - mean) / stddev > 3.0`
2. **Spike multiplier check** — `current_rate > mean * 5.0`

Whichever fires first triggers the response. The multiplier check catches cases where stddev is very small and the z-score alone would be slow to react.

If an IP's 4xx/5xx error rate in the last 60 seconds is 3x the baseline error rate, its z-score threshold is tightened from 3.0 to 2.0 — it gets flagged sooner.

Per-IP anomaly triggers a ban and a Slack alert. Global anomaly triggers a Slack alert only.

---

## Ban and Unban Schedule

Bans follow an exponential backoff schedule:

| Tier | Duration |
|---|---|
| 0 (first offence) | 10 minutes |
| 1 | 30 minutes |
| 2 | 2 hours |
| 3+ | Permanent |

The unbanner runs every 30 seconds. When a ban expires the iptables rule is removed, a Slack notification is sent, and the IP moves to the next tier. If it triggers another anomaly it gets banned again at the new tier duration. At tier 3 the IP is never unbanned.

---

## Setup Instructions

### 1. Provision a VPS

Launch an Ubuntu 22.04 instance with at least 2 vCPU and 2GB RAM. Open ports 22, 80, and 8080 in your firewall or security group.

### 2. Install dependencies

```bash
sudo apt update && sudo apt upgrade -y
sudo apt install -y docker.io docker-compose git
sudo systemctl start docker
sudo systemctl enable docker
sudo usermod -aG docker $USER
newgrp docker
```

### 3. Clone the repository

```bash
git clone https://github.com/yourusername/yourrepo.git
cd yourrepo
```

### 4. Configure the detector

Edit `detector/config.yaml` and fill in your Slack webhook URL:

```yaml
slack_webhook_url: "https://hooks.slack.com/services/YOUR/WEBHOOK/URL"
```

### 5. Create required log directories

```bash
sudo mkdir -p /var/log/detector
sudo chmod 777 /var/log/detector
```

### 6. Deploy the stack

```bash
docker-compose up -d --build
```

### 7. Verify everything is running

```bash
docker-compose ps
docker-compose logs -f detector
```

### 8. Point your domain at the server

Add an A record for `dashboard.yourdomain.com` pointing to your server's public IP. The dashboard is served on port 8080.

### 9. Verify the dashboard

Visit `http://dashboard.yourdomain.com:8080` in your browser. You should see the live metrics page refreshing every 3 seconds.

---

## Repository Structure

```
detector/
  main.go         — entry point, wires all components together
  monitor.go      — tails and parses nginx JSON access logs
  baseline.go     — rolling 30-minute baseline with hourly slots
  detector.go     — sliding window anomaly detection logic
  blocker.go      — iptables ban execution and audit logging
  unbanner.go     — backoff-based automatic unban scheduler
  notifier.go     — Slack webhook alerts
  dashboard.go    — live metrics HTTP dashboard and audit log writer
  config.yaml     — all thresholds and settings
  Dockerfile      — multi-stage build for minimal production image
nginx/
  nginx.conf      — reverse proxy config with JSON access logging
docs/
  architecture.png
screenshots/
  tool-running.png
  ban-slack.png
  unban-slack.png
  global-alert-slack.png
  iptables-banned.png
  audit-log.png
  baseline-graph.png
README.md
docker-compose.yml
```

---

## Audit Log Format

Every significant event is written to `/var/log/detector/audit.log` in this format:

```
[2026-04-29T22:13:45Z] BAN ip=192.168.1.50 | condition=anomaly detected | rate=87 | baseline=12.30 | stddev=3.10 | duration=10m0s
[2026-04-29T22:23:45Z] UNBAN ip=192.168.1.50 | condition= | rate=0 | baseline=12.30 | stddev=3.10 | duration=10m0s
[2026-04-29T22:14:00Z] BASELINE ip= | condition= | rate=1800 | baseline=12.30 | stddev=3.10 | duration=0s
```

---

## Blog Post

[Link to blog post on Hashnode/Dev.to]