package reporter

import (
	"fmt"
	"github.com/XunowID/kubecure/pkg/scanner"
	"github.com/fatih/color"
	"strings"
)

func Table(findings []scanner.Finding) string {
	if len(findings) == 0 {
		return color.GreenString("✓ No issues found\n")
	}

	var b strings.Builder
	b.WriteString(color.New(color.FgWhite, color.Bold).Sprintf("\n%-8s %-30s %-25s %s\n", "SEV", "RULE", "FILE", "MESSAGE"))
	b.WriteString(strings.Repeat("─", 110) + "\n")

	bySev := map[scanner.Severity][]scanner.Finding{
		scanner.Critical: {},
		scanner.High:     {},
		scanner.Medium:   {},
		scanner.Low:      {},
		scanner.Info:     {},
	}

	for _, f := range findings {
		bySev[f.Severity] = append(bySev[f.Severity], f)
	}

	order := []scanner.Severity{scanner.Critical, scanner.High, scanner.Medium, scanner.Low, scanner.Info}
	sevColors := map[scanner.Severity]func(a ...interface{}) string{
		scanner.Critical: color.New(color.FgRed, color.Bold).Sprintf,
		scanner.High:     color.RedString,
		scanner.Medium:   color.YellowString,
		scanner.Low:      color.CyanString,
		scanner.Info:     color.WhiteString,
	}

	for _, sev := range order {
		items := bySev[sev]
		for _, f := range items {
			s := sevColors[sev]
			file := f.File
			if file == "" {
				file = "-"
			}
			msg := f.Message
			if len(msg) > 55 {
				msg = msg[:52] + "..."
			}
			b.WriteString(fmt.Sprintf("%-8s %-30s %-25s %s\n",
				s(strings.ToUpper(string(sev))),
				f.RuleID,
				file,
				msg,
			))
		}
	}

	b.WriteString(strings.Repeat("─", 110) + "\n")
	b.WriteString(color.New(color.FgWhite, color.Bold).Sprintf("Total: %d findings\n", len(findings)))
	return b.String()
}

func RulesTable(rules []scanner.Rule) {
	if len(rules) == 0 {
		fmt.Println("No rules registered.")
		return
	}
	fmt.Printf("\n%-30s %-10s %-15s %s\n", "RULE ID", "SEVERITY", "CATEGORY", "DESCRIPTION")
	fmt.Println(strings.Repeat("─", 110))
	for _, r := range rules {
		sev := r.Severity()
		var sc func(a ...interface{}) string
		switch sev {
		case scanner.Critical:
			sc = color.New(color.FgRed, color.Bold).Sprintf
		case scanner.High:
			sc = color.RedString
		case scanner.Medium:
			sc = color.YellowString
		case scanner.Low:
			sc = color.CyanString
		default:
			sc = fmt.Sprint
		}
		desc := r.Description()
		if len(desc) > 60 {
			desc = desc[:57] + "..."
		}
		fmt.Printf("%-30s %-10s %-15s %s\n", r.ID(), sc(string(sev)), r.Category(), desc)
	}
	fmt.Println(strings.Repeat("─", 110))
	fmt.Printf("Total: %d rules\n\n", len(rules))
}
