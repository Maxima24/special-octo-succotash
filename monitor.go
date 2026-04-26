package main

import (
	"bufio"
	"encoding/json"
	"log"
	"os"
	"time"
)

type LogEntry struct {
	SourceIP     string `json:"source_ip"`
	Timestamp    string `json:"timestamp"`
	Method       string `json:"method"`
	Path         string `json:"path"`
	Status       int    `json:"status"`
	ResponseSize int    `json:"response_size"`
}

type TimestampedEntry struct {
	Entry     LogEntry
	CreatedAt time.Time
}

func tailLog(logCh chan<- LogEntry) {
	for {
		f, err := os.Open(cfg.LogPath)
		if err != nil {
			log.Printf("waiting for log file: %v", err)
			time.Sleep(2 * time.Second)
			continue
		}

		f.Seek(0, 2)

		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			line := scanner.Text()
			if line == "" {
				continue
			}

			var entry LogEntry
			if err := json.Unmarshal([]byte(line), &entry); err != nil {
				log.Printf("failed to parse log line: %v", err)
				continue
			}

			state.mu.Lock()
			state.TopIPs[entry.SourceIP]++
			state.mu.Unlock()

			logCh <- entry
		}

		f.Close()
		time.Sleep(500 * time.Millisecond)
	}
}
