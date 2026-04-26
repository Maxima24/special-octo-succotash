package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"time"
)

type SlackAlert struct {
	Condition   string
	IP          string
	Rate        float64
	Baseline    float64
	Timestamp   time.Time
	BanDuration string
}

func sendSlackAlert(alert SlackAlert) {
	text := fmt.Sprintf(
		"*[%s] Anomaly Detection Alert*\n"+
			"Condition: %s\n"+
			"IP: %s\n"+
			"Current Rate: %.0f req/s\n"+
			"Baseline Mean: %.2f\n"+
			"Timestamp: %s\n"+
			"Ban Duration: %s",
		alert.Timestamp.Format(time.RFC3339),
		alert.Condition,
		alert.IP,
		alert.Rate,
		alert.Baseline,
		alert.Timestamp.Format(time.RFC3339),
		alert.BanDuration,
	)

	payload := map[string]string{"text": text}
	body, err := json.Marshal(payload)
	if err != nil {
		log.Printf("failed to marshal slack payload: %v", err)
		return
	}

	resp, err := http.Post(cfg.SlackWebhookURL, "application/json", bytes.NewBuffer(body))
	if err != nil {
		log.Printf("failed to send slack alert: %v", err)
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		log.Printf("slack returned non-200: %d", resp.StatusCode)
	}
}	
