package main

import (
	"log"
	"time"
)

type IPWindow struct {
	entries  []TimestampedEntry
	errorCount int
}

var (
	ipWindows    = make(map[string]*IPWindow)
	globalWindow []TimestampedEntry
)

func evictOld(entries []TimestampedEntry, windowSecs int) []TimestampedEntry {
	cutoff := time.Now().Add(-time.Duration(windowSecs) * time.Second)
	i := 0
	for i < len(entries) && entries[i].CreatedAt.Before(cutoff) {
		i++
	}
	return entries[i:]
}

func getZscoreThreshold(ip string) float64 {
	w, ok := ipWindows[ip]
	if !ok {
		return cfg.Detection.ZscoreThreshold
	}

	baseline.mu.RLock()
	errorMean := baseline.errorMean
	baseline.mu.RUnlock()

	if errorMean > 0 && float64(w.errorCount) >= errorMean*cfg.Detection.ErrorRateMultiplier {
		return cfg.Detection.TightenedZscoreThreshold
	}
	return cfg.Detection.ZscoreThreshold
}

func isAnomolous(rate float64, threshold float64) bool {
	baseline.mu.RLock()
	mean := baseline.mean
	stddev := baseline.stddev
	baseline.mu.RUnlock()

	if mean == 0 {
		return false
	}

	zscore := (rate - mean) / stddev
	return zscore > threshold || rate > mean*cfg.Detection.SpikeMultiplier
}

func runDetector(logCh <-chan LogEntry) {
	for entry := range logCh {
		now := time.Now()
		tEntry := TimestampedEntry{Entry: entry, CreatedAt: now}

		globalWindow = append(globalWindow, tEntry)
		globalWindow = evictOld(globalWindow, cfg.Detection.WindowSeconds)

		globalRate := float64(len(globalWindow))

		state.mu.Lock()
		state.GlobalReqPS = globalRate
		state.mu.Unlock()

		if _, ok := ipWindows[entry.SourceIP]; !ok {
			ipWindows[entry.SourceIP] = &IPWindow{}
		}

		w := ipWindows[entry.SourceIP]
		w.entries = append(w.entries, tEntry)
		w.entries = evictOld(w.entries, cfg.Detection.WindowSeconds)

		if entry.Status >= 400 {
			w.errorCount++
		}

		ipRate := float64(len(w.entries))
		ipThreshold := getZscoreThreshold(entry.SourceIP)

		state.mu.RLock()
		_, alreadyBanned := state.BannedIPs[entry.SourceIP]
		state.mu.RUnlock()

		if !alreadyBanned && isAnomolous(ipRate, ipThreshold) {
			log.Printf("anomaly detected: ip=%s rate=%.0f", entry.SourceIP, ipRate)
			go banIP(entry.SourceIP, ipRate)
		}

		if isAnomolous(globalRate, cfg.Detection.ZscoreThreshold) {
			log.Printf("global anomaly detected: rate=%.0f", globalRate)
			go sendSlackAlert(SlackAlert{
				Condition: "global traffic spike",
				Rate:      globalRate,
				Baseline:  baseline.mean,
				Timestamp: now,
			})
		}
	}
}