package reporter

import (
	"encoding/json"
	"fmt"
	"github.com/XunowID/kubecure/pkg/scanner"
	"strings"
)

type SARIFReport struct {
	Schema  string          `json:"$schema"`
	Version string          `json:"version"`
	Runs    []SARIFRun      `json:"runs"`
}

type SARIFRun struct {
	Tool    SARIFTool       `json:"tool"`
	Results []SARIFResult   `json:"results"`
}

type SARIFTool struct {
	Driver SARIFDriver `json:"driver"`
}

type SARIFDriver struct {
	Name            string           `json:"name"`
	Version         string           `json:"version"`
	InformationURI  string           `json:"informationUri"`
	Rules           []SARIFRule      `json:"rules"`
}

type SARIFRule struct {
	ID          string          `json:"id"`
	ShortDesc   SARIFTextBlock  `json:"shortDescription"`
	FullDesc    SARIFTextBlock  `json:"fullDescription"`
	HelpURI     string          `json:"helpUri,omitempty"`
	Properties  map[string]string `json:"properties,omitempty"`
}

type SARIFTextBlock struct {
	Text string `json:"text"`
}

type SARIFResult struct {
	RuleID    string           `json:"ruleId"`
	Level     string           `json:"level"`
	Message   SARIFTextBlock   `json:"message"`
	Locations []SARIFLocation  `json:"locations"`
}

type SARIFLocation struct {
	PhysicalLocation SARIFPhysicalLocation `json:"physicalLocation"`
}

type SARIFPhysicalLocation struct {
	ArtifactLocation SARIFArtifactLocation `json:"artifactLocation"`
	Region           *SARIFRegion          `json:"region,omitempty"`
}

type SARIFArtifactLocation struct {
	URI string `json:"uri"`
}

type SARIFRegion struct {
	StartLine int `json:"startLine"`
}

func severityToLevel(sev scanner.Severity) string {
	switch sev {
	case scanner.Critical, scanner.High:
		return "error"
	case scanner.Medium:
		return "warning"
	case scanner.Low:
		return "note"
	default:
		return "note"
	}
}

func SARIF(findings []scanner.Finding, toolVersion string) (string, error) {
	rules := make(map[string]struct{})
	for _, f := range findings {
		rules[f.RuleID] = struct{}{}
	}

	var sarifRules []SARIFRule
	for ruleID := range rules {
		sarifRules = append(sarifRules, SARIFRule{
			ID: ruleID,
			ShortDesc: SARIFTextBlock{Text: fmt.Sprintf("Rule: %s", ruleID)},
			FullDesc:  SARIFTextBlock{Text: fmt.Sprintf("Findings for rule %s", ruleID)},
		})
	}

	var results []SARIFResult
	for _, f := range findings {
		loc := SARIFLocation{
			PhysicalLocation: SARIFPhysicalLocation{
				ArtifactLocation: SARIFArtifactLocation{URI: f.File},
			},
		}
		if f.Line > 0 {
			loc.PhysicalLocation.Region = &SARIFRegion{StartLine: f.Line}
		}
		results = append(results, SARIFResult{
			RuleID:  f.RuleID,
			Level:   severityToLevel(f.Severity),
			Message: SARIFTextBlock{Text: f.Message},
			Locations: []SARIFLocation{loc},
		})
	}

	if results == nil {
		results = []SARIFResult{}
	}

	if toolVersion == "" {
		toolVersion = "1.0.0"
	}

	r := SARIFReport{
		Schema:  "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
		Version: "2.1.0",
		Runs: []SARIFRun{{
			Tool: SARIFTool{
				Driver: SARIFDriver{
					Name:           "kubecure",
					Version:        toolVersion,
					InformationURI: "https://github.com/XunowID/kubecure",
					Rules:          sarifRules,
				},
			},
			Results: results,
		}},
	}

	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return "", fmt.Errorf("SARIF marshal: %w", err)
	}

	custom := strings.Replace(string(b), `"$schema"`, "$schema", 1)
	return custom, nil
}
