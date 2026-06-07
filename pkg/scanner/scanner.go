package scanner

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

type Severity string

const (
	Critical Severity = "CRITICAL"
	High     Severity = "HIGH"
	Medium   Severity = "MEDIUM"
	Low      Severity = "LOW"
	Info     Severity = "INFO"
)

type Finding struct {
	RuleID    string   `json:"rule_id"`
	Severity  Severity `json:"severity"`
	Message   string   `json:"message"`
	Category  string   `json:"category"`
	File      string   `json:"file"`
	Line      int      `json:"line"`
	Remediate string   `json:"remediate,omitempty"`
}

type Rule interface {
	ID() string
	Name() string
	Severity() Severity
	Category() string
	Description() string
	Match(resource map[string]interface{}, path string) *Finding
}

type Scanner struct {
	rules []Rule
}

func New() *Scanner {
	return &Scanner{}
}

func (s *Scanner) Register(r Rule) {
	s.rules = append(s.rules, r)
}

func (s *Scanner) Rules() []Rule {
	return s.rules
}

func (s *Scanner) ScanFile(path string) ([]Finding, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	findings, err := s.ScanYAML(data)
	if err != nil {
		return nil, err
	}
	for i := range findings {
		findings[i].File = path
	}
	return findings, nil
}

func (s *Scanner) ScanDir(dir string) ([]Finding, error) {
	var findings []Finding
	err := filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext != ".yaml" && ext != ".yml" && ext != ".json" {
			return nil
		}
		f, err := s.ScanFile(path)
		if err != nil {
			fmt.Fprintf(os.Stderr, "kubecure: skip %s: %v\n", path, err)
			return nil
		}
		findings = append(findings, f...)
		return nil
	})
	return findings, err
}

func (s *Scanner) ScanYAML(data []byte) ([]Finding, error) {
	var docs []map[string]interface{}

	decoder := yaml.NewDecoder(strings.NewReader(string(data)))
	for {
		var doc map[string]interface{}
		err := decoder.Decode(&doc)
		if err != nil {
			break
		}
		if doc == nil {
			continue
		}
		docs = append(docs, doc)
	}

	if len(docs) == 0 {
		// Try JSON
		if err := yaml.Unmarshal(data, &docs); err != nil {
			var single map[string]interface{}
			if err2 := yaml.Unmarshal(data, &single); err2 != nil {
				return nil, fmt.Errorf("parse error: %v", err2)
			}
			docs = []map[string]interface{}{single}
		}
	}

	var findings []Finding
	for _, doc := range docs {
		resources := extractResources(doc)
		for _, res := range resources {
			for _, rule := range s.rules {
				path := getResourcePath(res)
				if f := rule.Match(res, path); f != nil {
					findings = append(findings, *f)
				}
			}
		}
	}
	return findings, nil
}

func extractResources(doc map[string]interface{}) []map[string]interface{} {
	kind, _ := doc["kind"].(string)
	if kind == "" {
		var list []map[string]interface{}
		items, _ := doc["items"].([]interface{})
		for _, item := range items {
			if m, ok := item.(map[string]interface{}); ok {
				list = append(list, m)
			}
		}
		if len(list) > 0 {
			return list
		}
		return []map[string]interface{}{doc}
	}
	return []map[string]interface{}{doc}
}

func getResourcePath(res map[string]interface{}) string {
	apiVersion, _ := res["apiVersion"].(string)
	kind, _ := res["kind"].(string)
	meta, _ := res["metadata"].(map[string]interface{})
	name := ""
	if meta != nil {
		name, _ = meta["name"].(string)
	}
	if name != "" {
		return fmt.Sprintf("%s/%s(%s)", apiVersion, kind, name)
	}
	return fmt.Sprintf("%s/%s", apiVersion, kind)
}
