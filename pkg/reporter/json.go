package reporter

import (
	"encoding/json"
	"fmt"
	"github.com/XunowID/kubecure/pkg/scanner"
)

type JSONReport struct {
	Summary  JSONSummary       `json:"summary"`
	Findings []scanner.Finding `json:"findings"`
}

type JSONSummary struct {
	Total    int            `json:"total"`
	BySev    map[string]int `json:"by_severity"`
	ByRule   map[string]int `json:"by_rule"`
}

func JSON(findings []scanner.Finding) (string, error) {
	r := JSONReport{
		Findings: findings,
		Summary: JSONSummary{
			Total:  len(findings),
			BySev:  make(map[string]int),
			ByRule: make(map[string]int),
		},
	}
	for _, f := range findings {
		r.Summary.BySev[string(f.Severity)]++
		r.Summary.ByRule[f.RuleID]++
	}
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return "", fmt.Errorf("JSON marshal: %w", err)
	}
	return string(b), nil
}
