package main

import (
	"log"
	"os/exec"
	"time"
)

func runUnbanner() {
	ticker := time.NewTicker(30 * time.Second)

	for range ticker.C {
		now := time.Now()

		state.mu.Lock()
		for ip, ban := range state.BannedIPs {
			if ban.Tier >= len(unbanDurations) {
				continue
			}

			if now.Sub(ban.BannnedAt) >= ban.Duration {
				cmd := exec.Command("iptables", "-D", "INPUT", "-s", ip, "-j", "DROP")
				if err := cmd.Run(); err != nil {
					log.Printf("iptables unban failed for %s: %v", ip, err)
					continue
				}

				writeAuditLog("UNBAN", ip, "", 0, baseline.mean, baseline.stddev, ban.Duration)

				nextTier := ban.Tier + 1
				if nextTier >= len(unbanDurations) {
					log.Printf("ip=%s permanently banned", ip)
					ban.Tier = nextTier
					go sendSlackAlert(SlackAlert{
						Condition: "permanent ban",
						IP:        ip,
						Timestamp: now,
						Baseline:  baseline.mean,
					})
					continue
				}

				nextDuration := unbanDurations[nextTier]
				delete(state.BannedIPs, ip)

				log.Printf("unbanned ip=%s next_tier=%d", ip, nextTier)

				go sendSlackAlert(SlackAlert{
					Condition:   "unban",
					IP:          ip,
					Timestamp:   now,
					Baseline:    baseline.mean,
					BanDuration: nextDuration.String(),
				})
			}
		}
		state.mu.Unlock()
	}
}