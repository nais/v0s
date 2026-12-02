package reconcile

import (
	"context"
	"sync"
	"time"

	"github.com/nais/v0s/internal/database"
	"github.com/nais/v0s/internal/v0s"
	"github.com/prometheus/client_golang/prometheus"
)

const workloadMetricsTimeout = time.Minute

var (
	workloadVulnerabilitiesDesc = prometheus.NewDesc(
		"nais_workload_vulnerabilities",
		"Number of unique unsuppressed vulnerabilities in a workload, by highest severity.",
		[]string{"environment", "team", "workload", "severity"}, nil,
	)
	workloadKEVDesc = prometheus.NewDesc(
		"nais_workload_vulnerabilities_kev",
		"Number of unique unsuppressed vulnerabilities in a workload listed in CISA KEV. Absent until the KEV catalog is loaded.",
		[]string{"environment", "team", "workload"}, nil,
	)
)

type workloadCollector struct {
	db        *database.DB
	mu        sync.RWMutex
	counts    []database.WorkloadVulnerabilityCounts
	kevLoaded bool
}

func (c *workloadCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- workloadVulnerabilitiesDesc
	ch <- workloadKEVDesc
}

// refresh keeps the previous counts on failure, so a slow query does not make series disappear.
func (c *workloadCollector) refresh(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, workloadMetricsTimeout)
	defer cancel()
	counts, kevLoaded, err := c.db.ListWorkloadVulnerabilityCounts(ctx)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.counts, c.kevLoaded = counts, kevLoaded
	c.mu.Unlock()
	return nil
}

func (c *workloadCollector) Collect(ch chan<- prometheus.Metric) {
	c.mu.RLock()
	counts, kevLoaded := c.counts, c.kevLoaded
	c.mu.RUnlock()
	for _, row := range counts {
		w, s := row.Workload, row.Severity
		for _, severity := range []struct {
			name  v0s.Severity
			count int64
		}{
			{v0s.SeverityCritical, s.Critical},
			{v0s.SeverityHigh, s.High},
			{v0s.SeverityMedium, s.Medium},
			{v0s.SeverityLow, s.Low},
			{v0s.SeverityUnknown, s.Unknown},
		} {
			ch <- prometheus.MustNewConstMetric(workloadVulnerabilitiesDesc, prometheus.GaugeValue,
				float64(severity.count), w.Environment, w.Team, w.Name, string(severity.name))
		}
		if kevLoaded {
			ch <- prometheus.MustNewConstMetric(workloadKEVDesc, prometheus.GaugeValue,
				float64(row.KEV), w.Environment, w.Team, w.Name)
		}
	}
}

func (m *Metrics) refreshWorkloads(ctx context.Context) error {
	if err := m.workloads.refresh(ctx); err != nil {
		return err
	}
	m.workloadsSuccess.SetToCurrentTime()
	return nil
}
