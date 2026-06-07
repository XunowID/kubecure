package cmd

import (
	"fmt"
	"os"

	"github.com/spf13/cobra"
	"github.com/XunowID/kubecure/pkg/scanner"
	"github.com/XunowID/kubecure/pkg/rules"
	"github.com/XunowID/kubecure/pkg/reporter"
)

var (
	severity string
	outputFmt string
	failOn string
	exclude []string
)

var rootCmd = &cobra.Command{
	Use:   "kubecure",
	Short: "Kubernetes manifest security scanner",
	Long:  `Scans Kubernetes YAML/JSON manifests for misconfigurations, security issues, and best practice violations.`,
}

var scanCmd = &cobra.Command{
	Use:   "scan [files...]",
	Short: "Scan files or directories",
	Args:  cobra.MinimumNArgs(1),
	Run: func(cmd *cobra.Command, args []string) {
		s := scanner.New()
		for _, r := range rules.All(skipRules(exclude)) {
			s.Register(r)
		}

		var findings []scanner.Finding
		for _, path := range args {
			info, err := os.Stat(path)
			if err != nil {
				fmt.Fprintf(os.Stderr, "kubecure: %v\n", err)
				continue
			}
			if info.IsDir() {
				f, err := s.ScanDir(path)
				if err != nil {
					fmt.Fprintf(os.Stderr, "kubecure: %v\n", err)
					continue
				}
				findings = append(findings, f...)
			} else {
				f, err := s.ScanFile(path)
				if err != nil {
					fmt.Fprintf(os.Stderr, "kubecure: %v\n", err)
					continue
				}
				findings = append(findings, f...)
			}
		}

		filtered := filterBySeverity(findings, severity)
		printOutput(filtered)

		if failOn != "" {
			maxSev := severityScore(failOn)
			for _, f := range filtered {
				if severityScore(string(f.Severity)) >= maxSev {
					os.Exit(1)
				}
			}
		}
	},
}

var listRulesCmd = &cobra.Command{
	Use:   "list-rules",
	Short: "List all available rules",
	Run: func(cmd *cobra.Command, args []string) {
		s := scanner.New()
		for _, r := range rules.All(nil) {
			s.Register(r)
		}
		reporter.RulesTable(s.Rules())
	},
}

var checkStdinCmd = &cobra.Command{
	Use:   "check",
	Short: "Scan from stdin",
	Run: func(cmd *cobra.Command, args []string) {
		data, err := os.ReadAll(os.Stdin)
		if err != nil {
			fmt.Fprintf(os.Stderr, "kubecure: read stdin: %v\n", err)
			os.Exit(1)
		}

		s := scanner.New()
		for _, r := range rules.All(skipRules(exclude)) {
			s.Register(r)
		}

		findings, err := s.ScanYAML(data)
		if err != nil {
			fmt.Fprintf(os.Stderr, "kubecure: %v\n", err)
			os.Exit(1)
		}

		filtered := filterBySeverity(findings, severity)
		printOutput(filtered)

		if failOn != "" {
			maxSev := severityScore(failOn)
			for _, f := range filtered {
				if severityScore(string(f.Severity)) >= maxSev {
					os.Exit(1)
				}
			}
		}
	},
}

func severityScore(s string) int {
	switch s {
	case "CRITICAL":
		return 5
	case "HIGH":
		return 4
	case "MEDIUM":
		return 3
	case "LOW":
		return 2
	case "INFO":
		return 1
	default:
		return 0
	}
}

func filterBySeverity(findings []scanner.Finding, minSev string) []scanner.Finding {
	if minSev == "" {
		return findings
	}
	threshold := severityScore(minSev)
	var filtered []scanner.Finding
	for _, f := range findings {
		if severityScore(string(f.Severity)) >= threshold {
			filtered = append(filtered, f)
		}
	}
	return filtered
}

func skipRules(exclude []string) map[string]bool {
	m := make(map[string]bool)
	for _, e := range exclude {
		m[e] = true
	}
	return m
}

func printOutput(findings []scanner.Finding) {
	switch outputFmt {
	case "json":
		out, err := reporter.JSON(findings)
		if err != nil {
			fmt.Fprintf(os.Stderr, "kubecure: %v\n", err)
			os.Exit(1)
		}
		fmt.Println(out)
	case "sarif":
		out, err := reporter.SARIF(findings, "1.0.0")
		if err != nil {
			fmt.Fprintf(os.Stderr, "kubecure: %v\n", err)
			os.Exit(1)
		}
		fmt.Println(out)
	default:
		fmt.Print(reporter.Table(findings))
	}
}

func Execute() {
	scanCmd.Flags().StringVarP(&severity, "severity", "s", "", "Minimum severity (LOW/MEDIUM/HIGH/CRITICAL)")
	scanCmd.Flags().StringVarP(&outputFmt, "output", "o", "table", "Output format (table/json/sarif)")
	scanCmd.Flags().StringVar(&failOn, "fail-on", "", "Exit code 1 if findings >= severity")
	scanCmd.Flags().StringSliceVar(&exclude, "exclude-rule", nil, "Rules to exclude")

	checkStdinCmd.Flags().StringVarP(&severity, "severity", "s", "", "Minimum severity")
	checkStdinCmd.Flags().StringVarP(&outputFmt, "output", "o", "table", "Output format")
	checkStdinCmd.Flags().StringVar(&failOn, "fail-on", "", "Exit code 1 if findings >= severity")
	checkStdinCmd.Flags().StringSliceVar(&exclude, "exclude-rule", nil, "Rules to exclude")

	rootCmd.AddCommand(scanCmd)
	rootCmd.AddCommand(listRulesCmd)
	rootCmd.AddCommand(checkStdinCmd)

	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
