package main

import (
	"log"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

type DetectionConfig struct {
	WindowSeconds                 int
	BaselineWindowMinutes         int
	BaselineRecalcIntervalSeconds int
	ZscoreThreshold               float64
	SpikeMultiplier               float64
	ErrorRateMultiplier           float64
	TightenedZscoreThreshold      float64
	MinBaselineSamples            int
}

type Config struct {
	SlackWebhookURL string
	LogPath         string
	AuditLogPath    string
	DashboardPort   int
	Detection       DetectionConfig
	UnbanDurations  []string
}

type BannedIP struct {
	IP       string
	BannedAt time.Time
	Tier     int
	Duration time.Duration
}

type SharedState struct {
	mu          sync.RWMutex
	BannedIPs   map[string]*BannedIP
	GlobalReqPS float64
	TopIPs      map[string]int
	Mean        float64
	Stddev      float64
	Uptime      time.Time
}

var (
	cfg   Config
	state SharedState
)

func getEnv(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}

func loadConfig() {
	port, _ := strconv.Atoi(getEnv("DASHBOARD_PORT", "8080"))
	zscore, _ := strconv.ParseFloat(getEnv("ZSCORE_THRESHOLD", "3.0"), 64)
	spike, _ := strconv.ParseFloat(getEnv("SPIKE_MULTIPLIER", "5.0"), 64)
	errMult, _ := strconv.ParseFloat(getEnv("ERROR_RATE_MULTIPLIER", "3.0"), 64)
	tightened, _ := strconv.ParseFloat(getEnv("TIGHTENED_ZSCORE", "2.0"), 64)
	window, _ := strconv.Atoi(getEnv("WINDOW_SECONDS", "60"))
	baselineWindow, _ := strconv.Atoi(getEnv("BASELINE_WINDOW_MINUTES", "30"))
	recalcInterval, _ := strconv.Atoi(getEnv("BASELINE_RECALC_SECONDS", "60"))
	minSamples, _ := strconv.Atoi(getEnv("MIN_BASELINE_SAMPLES", "300"))

	cfg = Config{
		SlackWebhookURL: getEnv("SLACK_WEBHOOK_URL", ""),
		LogPath:         getEnv("LOG_PATH", "/var/log/nginx/hng-access.log"),
		AuditLogPath:    getEnv("AUDIT_LOG_PATH", "/var/log/detector/audit.log"),
		DashboardPort:   port,
		UnbanDurations:  strings.Split(getEnv("UNBAN_DURATIONS", "10m,30m,2h"), ","),
		Detection: DetectionConfig{
			WindowSeconds:                 window,
			BaselineWindowMinutes:         baselineWindow,
			BaselineRecalcIntervalSeconds: recalcInterval,
			ZscoreThreshold:               zscore,
			SpikeMultiplier:               spike,
			ErrorRateMultiplier:           errMult,
			TightenedZscoreThreshold:      tightened,
			MinBaselineSamples:            minSamples,
		},
	}
}

func main() {
	loadConfig()

	if cfg.SlackWebhookURL == "" {
		log.Println("warning: SLACK_WEBHOOK_URL not set")
	}

	state = SharedState{
		BannedIPs: make(map[string]*BannedIP),
		TopIPs:    make(map[string]int),
		Uptime:    time.Now(),
	}

	logCh := make(chan LogEntry, 1000)

	go tailLog(logCh)
	go runBaseline()
	go runDetector(logCh)
	go runUnbanner()
	go runDashboard()

	log.Println("detector running...")
	select {}
}
