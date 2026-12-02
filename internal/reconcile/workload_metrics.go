package reconcile

import (
	"context"

	"github.com/nais/v0s/internal/database"
	"github.com/prometheus/client_golang/prometheus"
)

var (
	workloadVulnerabilitiesDesc = prometheus.NewDesc(
		"nais_workload_vulnerabilities",
		"Number of unsuppressed findings in a workload, grouped by severity.",
		[]string{"environment", "team", "workload", "severity"}, nil,
	)
	workloadKEVDesc = prometheus.NewDesc(
		"nais_workload_vulnerabilities_kev",
		"Number of unsuppressed findings in a workload listed in CISA KEV. Absent until the KEV catalog is loaded.",
		[]string{"environment", "team", "workload"}, nil,
	)
)

type workloadCollector struct {
	db *database.DB
}

func (c *workloadCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- workloadVulnerabilitiesDesc
	ch <- workloadKEVDesc
}

func (c *workloadCollector) Collect(ch chan<- prometheus.Metric) {
	ctx, cancel := context.WithTimeout(context.Background(), countTimeout)
	defer cancel()
	counts, err := c.db.ListWorkloadVulnerabilityCounts(ctx)
	if err != nil {
		ch <- prometheus.NewInvalidMetric(workloadVulnerabilitiesDesc, err)
		ch <- prometheus.NewInvalidMetric(workloadKEVDesc, err)
		return
	}
	for _, row := range counts {
		w, s := row.Workload, row.Severity
		for _, severity := range []struct {
			name  string
			count int64
		}{
			{"CRITICAL", s.Critical},
			{"HIGH", s.High},
			{"MEDIUM", s.Medium},
			{"LOW", s.Low},
			{"UNKNOWN", s.Unknown},
		} {
			ch <- prometheus.MustNewConstMetric(workloadVulnerabilitiesDesc, prometheus.GaugeValue,
				float64(severity.count), w.Environment, w.Team, w.Name, severity.name)
		}
		if row.KEVAvailable {
			ch <- prometheus.MustNewConstMetric(workloadKEVDesc, prometheus.GaugeValue,
				float64(row.KEV), w.Environment, w.Team, w.Name)
		}
	}
}
