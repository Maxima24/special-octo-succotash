package main

import (
	"log"
	"os"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

type Config struct {
	SlackWebhookUrl string `yaml:"slack_webhook_url"`
	LogPath         string `yaml:"log_path"`
	AuditLogPath    string `yaml:"audit_log_path"`
	DashboardPort   int    `yaml:"dashboard_port"`
	Detection       struct {
		WindowSeconds                 int     `yaml:"window_seconds"`
		BaselineWindowMinutes         int     `yaml:"baseline_window_minutes"`
		BaselineRecalcIntervalSeconds int     `yaml:"baseline_recalc_interval_seconds"`
		ZscoreThreshold               float64 `yaml:"zscore_threshold"`
		SpikeMultiplier               float64 `yaml:"spike_multiplier"`
		ErrorRateMultiplier           float64 `yaml:"error_rate_multiplier"`
		TightenedZscoreThreshold      float64 `yaml:"tightened_zscore_threshold"`
		MinBaselineSamples            int     `yaml:"min_baseline_samples"`
	}
	UnBanDurations []string `yaml:"unban_durations"`
}

type BannedIp struct {
	IP        string
	BannnedAt time.Time
	Tier      int
	Duration  time.Duration
}
type SharedState struct {
	mu          sync.RWMutex
	BannedIPs   map[string]*BannedIp
	GlobalReqPS float64
	TopIps      map[string]int
	Mean        float64
	Stddev      float64
	Uptime      time.Time
}

var (
	cfg   Config
	state SharedState
)

func loadConfig(path string) error {
	f, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return yaml.Unmarshal(f, cfg)
}

func main() {
	if err := loadConfig("Config.yaml"); err != nil {
		log.Fatalf("failed to load config %v", err)
	}
	state = SharedState{
		BannedIPs: make(map[string]*BannedIp),
		TopIps:    make(map[string]int),
		Uptime:    time.Now(),
	}
	logCh := make(chan LogEntry, 100)

	go tailLog(logCh)
	go runBaseline()
	go runDetector(logCh)
	go runUnbanner()
	go runDashboard()

	log.Println("detector running...")
	select {}
}
