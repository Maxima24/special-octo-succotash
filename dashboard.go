package main

import (
	"os"
	"fmt"
	"log"
	"net/http"
	"runtime"
	"strings"
	"time"
)

func runDashboard() {
	http.HandleFunc("/", handleDashboard)
	addr := fmt.Sprintf(":%d", cfg.DashboardPort)
	log.Printf("dashboard running on %s", addr)
	if err := http.ListenAndServe(addr, nil); err != nil {
		log.Fatalf("dashboard failed: %v", err)
	}
}

func handleDashboard(w http.ResponseWriter, r *http.Request) {
	state.mu.RLock()
	bannedIPs := make(map[string]*BannedIp)
	for k, v := range state.BannedIPs {
		bannedIPs[k] = v
	}
	globalReqPS := state.GlobalReqPS
	topIPs := make(map[string]int)
	for k, v := range state.TopIps {
		topIPs[k] = v
	}
	mean := state.Mean
	stddev := state.Stddev
	uptime := state.Uptime
	state.mu.RUnlock()

	var memStats runtime.MemStats
	runtime.ReadMemStats(&memStats)
	memMB := memStats.Alloc / 1024 / 1024

	uptimeDur := time.Since(uptime).Round(time.Second)

	bannedRows := ""
	for ip, ban := range bannedIPs {
		permanent := ban.Tier >= len(unbanDurations)
		durStr := ban.Duration.String()
		if permanent {
			durStr = "permanent"
		}
		bannedRows += fmt.Sprintf(`
			<tr>
				<td>%s</td>
				<td>%s</td>
				<td>%d</td>
				<td>%s</td>
			</tr>`, ip, ban.BannnedAt.Format(time.RFC3339), ban.Tier, durStr)
	}
	if bannedRows == "" {
		bannedRows = `<tr><td colspan="4">No banned IPs</td></tr>`
	}

	topIPRows := ""
	for ip, count := range topIPs {
		topIPRows += fmt.Sprintf(`<tr><td>%s</td><td>%d</td></tr>`, ip, count)
	}

	html := fmt.Sprintf(`<!DOCTYPE html>
<html>
<head>
	<meta charset="utf-8">
	<title>Anomaly Detector Dashboard</title>
	<style>
		body { font-family: monospace; background: #0f0f0f; color: #00ff00; padding: 20px; }
		h1 { color: #00ff00; }
		h2 { color: #00cc00; margin-top: 30px; }
		table { border-collapse: collapse; width: 100%%; margin-bottom: 20px; }
		th, td { border: 1px solid #00ff00; padding: 8px 12px; text-align: left; }
		th { background: #001a00; }
		.stat { display: inline-block; background: #001a00; border: 1px solid #00ff00; padding: 10px 20px; margin: 8px; border-radius: 4px; }
		.stat span { font-size: 24px; display: block; }
	</style>
	<script>
		setTimeout(() => location.reload(), 3000);
	</script>
</head>
<body>
	<h1>Anomaly Detection Dashboard</h1>

	<div>
		<div class="stat">Global Req/s<span>%.0f</span></div>
		<div class="stat">Mean<span>%.2f</span></div>
		<div class="stat">Stddev<span>%.2f</span></div>
		<div class="stat">Uptime<span>%s</span></div>
		<div class="stat">Memory<span>%d MB</span></div>
		<div class="stat">Banned IPs<span>%d</span></div>
	</div>

	<h2>Banned IPs</h2>
	<table>
		<tr><th>IP</th><th>Banned At</th><th>Tier</th><th>Duration</th></tr>
		%s
	</table>

	<h2>Top Source IPs</h2>
	<table>
		<tr><th>IP</th><th>Total Requests</th></tr>
		%s
	</table>
</body>
</html>`,
		globalReqPS, mean, stddev,
		uptimeDur.String(),
		memMB,
		len(bannedIPs),
		bannedRows,
		topIPRows,
	)

	w.Header().Set("Content-Type", "text/html")
	fmt.Fprint(w, html)
}

func writeAuditLog(action, ip, condition string, rate, mean, stddev float64, duration time.Duration) {
	line := fmt.Sprintf(
		"[%s] %s ip=%s | condition=%s | rate=%.0f | baseline=%.2f | stddev=%.2f | duration=%s\n",
		time.Now().Format(time.RFC3339),
		action,
		ip,
		condition,
		rate,
		mean,
		stddev,
		duration,
	)

	f, err := openAuditLog()
	if err != nil {
		log.Printf("audit log error: %v", err)
		return
	}
	defer f.Close()
	f.WriteString(line)
	log.Print(strings.TrimSpace(line))
}

func openAuditLog() (*os.File, error) {
	return os.OpenFile(cfg.AuditLogPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
}