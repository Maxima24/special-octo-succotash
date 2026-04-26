package main

import (
	"fmt"
	"log"
	"os/exec"
	"time"
)

var unbanDurations = []time.Duration{
	10 * time.Minute,
	30 * time.Minute,
	2 * time.Hour,
}

func banIP(ip string, rate float64) {
	state.mu.Lock()
	defer state.mu.Unlock()

	if _, exists := state.BannedIPs[ip]; exists {
		return
	}

	duration := unbanDurations[0]

	cmd := exec.Command("iptables", "-I", "INPUT", "-s", ip, "-j", "DROP")
	if err := cmd.Run(); err != nil {
		log.Printf("iptables ban failed for %s: %v", ip, err)
		return
	}

	ban := &BannedIp{
		IP:       ip,
		BannnedAt: time.Now(),
		Tier:     0,
		Duration: duration,
	}
	state.BannedIPs[ip] = ban

	writeAuditLog("BAN", ip, "anomaly detected", rate, baseline.mean, baseline.stddev, duration)

	log.Printf("banned ip=%s duration=%s", ip, duration)

	go sendSlackAlert(SlackAlert{
		Condition:   "per-ip anomaly",
		IP:          ip,
		Rate:        rate,
		Baseline:    baseline.mean,
		Timestamp:   time.Now(),
		BanDuration: fmt.Sprintf("%s", duration),
	})
}