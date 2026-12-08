package database

import (
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promauto"
)

func (db *DB) RegisterSummaryMetrics(reg prometheus.Registerer) {
	db.summaryDuration = promauto.With(reg).NewHistogramVec(prometheus.HistogramOpts{
		Name:    "v0s_summary_phase_duration_seconds",
		Help:    "Client-observed duration of attempted summary database phases, including failed attempts.",
		Buckets: prometheus.DefBuckets,
	}, []string{"operation", "selector", "phase", "result"})
}

type summaryObservation struct {
	duration            *prometheus.HistogramVec
	operation, selector string
}

func (db *DB) summaryObservation(selection WorkloadFilter, teams []string) summaryObservation {
	observation := summaryObservation{duration: db.summaryDuration, operation: "get", selector: "omitted"}
	if teams != nil {
		observation.operation = "batch"
	}
	if selection.Selector != nil {
		observation.selector = "explicit"
		if len(selection.Selector.Workloads) == 0 {
			observation.selector = "empty"
		}
	}
	return observation
}

func (o summaryObservation) record(phase string, start time.Time, err error) {
	if o.duration == nil {
		return
	}
	result := "ok"
	if err != nil {
		result = "error"
	}
	o.duration.WithLabelValues(o.operation, o.selector, phase, result).Observe(time.Since(start).Seconds())
}
