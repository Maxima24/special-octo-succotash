package main

import (
	"log"
	"math"
	"sync"
	"time"
)

type Baseline struct {
	mu          sync.RWMutex
	window      []float64
	hourlySlots map[int][]float64
	mean        float64
	stddev      float64
	errorMean   float64
}

var baseline = &Baseline{
	hourlySlots: make(map[int][]float64),
}

func (b *Baseline) addSample(count float64) {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.window = append(b.window, count)

	maxSamples := cfg.Detection.BaselineWindowMinutes * 60
	if len(b.window) > maxSamples {
		b.window = b.window[len(b.window)-maxSamples:]
	}

	hour := time.Now().Hour()
	b.hourlySlots[hour] = append(b.hourlySlots[hour], count)
}

func (b *Baseline) recalculate() {
	b.mu.Lock()
	defer b.mu.Unlock()

	hour := time.Now().Hour()
	var samples []float64

	if len(b.hourlySlots[hour]) >= cfg.Detection.MinBaselineSamples {
		samples = b.hourlySlots[hour]
	} else {
		samples = b.window
	}

	if len(samples) == 0 {
		return
	}

	mean := calcMean(samples)
	stddev := calcStddev(samples, mean)

	if stddev < 1.0 {
		stddev = 1.0
	}
	if mean < 1.0 {
		mean = 1.0
	}

	b.mean = mean
	b.stddev = stddev

	state.mu.Lock()
	state.Mean = mean
	state.Stddev = stddev
	state.mu.Unlock()

	writeAuditLog("BASELINE", "", "", float64(len(samples)), mean, stddev, 0)
	log.Printf("baseline recalculated: mean=%.2f stddev=%.2f samples=%d", mean, stddev, len(samples))
}

func calcMean(data []float64) float64 {
	if len(data) == 0 {
		return 0
	}
	sum := 0.0
	for _, v := range data {
		sum += v
	}
	return sum / float64(len(data))
}

func calcStddev(data []float64, mean float64) float64 {
	if len(data) == 0 {
		return 0
	}
	sum := 0.0
	for _, v := range data {
		diff := v - mean
		sum += diff * diff
	}
	return math.Sqrt(sum / float64(len(data)))
}

func runBaseline() {
	ticker := time.NewTicker(time.Second)
	recalcTicker := time.NewTicker(
		time.Duration(cfg.Detection.BaselineRecalcIntervalSeconds) * time.Second,
	)

	for {
		select {
		case <-ticker.C:
			state.mu.RLock()
			count := state.GlobalReqPS
			state.mu.RUnlock()
			baseline.addSample(count)

		case <-recalcTicker.C:
			baseline.recalculate()
		}
	}
}