package rules

import (
	"fmt"
	"github.com/XunowID/kubecure/pkg/scanner"
	"strings"
)

var latestTagRule = scanner.BaseRule{
	IDVal:   "latest-tag",
	NameVal: "Container uses latest tag",
	Sev:     scanner.Medium,
	Cat:     "best-practices",
	DescVal: "Using the latest tag is not recommended for production",
	RemediateVal: "Use a specific version tag instead of 'latest'",
	MatchFn: func(res map[string]interface{}) *scanner.Finding {
		pods := extractPodSpecs(res)
		for _, pod := range pods {
			containers := getContainers(pod)
			for _, c := range containers {
				image, _ := c["image"].(string)
				if image == "" {
					continue
				}
				parts := strings.SplitN(image, ":", 2)
				if len(parts) < 2 || parts[1] == "latest" || strings.HasSuffix(parts[0], "@sha256") {
					// if no tag -> implicitly latest
					if len(parts) < 2 {
						return &scanner.Finding{
							RuleID:   "latest-tag",
							Severity: scanner.Medium,
							Message:  fmt.Sprintf("Container %s uses image '%s' with implicit latest tag", getName(c), image),
							Category: "best-practices",
						}
					}
				}
				if len(parts) == 2 && parts[1] == "latest" {
					return &scanner.Finding{
						RuleID:   "latest-tag",
						Severity: scanner.Medium,
						Message:  fmt.Sprintf("Container %s uses image '%s' with latest tag", getName(c), image),
						Category: "best-practices",
					}
				}
			}
		}
		return nil
	},
}

var noPullPolicyRule = scanner.BaseRule{
	IDVal:   "no-image-pull-policy",
	NameVal: "Container has no imagePullPolicy",
	Sev:     scanner.Low,
	Cat:     "best-practices",
	DescVal: "Explicit imagePullPolicy is recommended",
	RemediateVal: "Set spec.imagePullPolicy to Always, IfNotPresent, or Never",
	MatchFn: func(res map[string]interface{}) *scanner.Finding {
		pods := extractPodSpecs(res)
		for _, pod := range pods {
			containers := getContainers(pod)
			for _, c := range containers {
				if _, ok := c["imagePullPolicy"]; !ok {
					return &scanner.Finding{
						RuleID:   "no-image-pull-policy",
						Severity: scanner.Low,
						Message:  fmt.Sprintf("Container %s has no imagePullPolicy", getName(c)),
						Category: "best-practices",
					}
				}
			}
		}
		return nil
	},
}

var plaintextEnvRule = scanner.BaseRule{
	IDVal:   "plaintext-env-secret",
	NameVal: "Environment variable uses valueFrom.secretKeyRef",
	Sev:     scanner.High,
	Cat:     "best-practices",
	DescVal: "Sensitive data should use secretKeyRef instead of plain values",
	RemediateVal: "Use env.valueFrom.secretKeyRef for sensitive values",
	MatchFn: func(res map[string]interface{}) *scanner.Finding {
		pods := extractPodSpecs(res)
		for _, pod := range pods {
			containers := getContainers(pod)
			for _, c := range containers {
				envVars, _ := c["env"].([]interface{})
				for _, e := range envVars {
					env, _ := e.(map[string]interface{})
					if env == nil {
						continue
					}
					name, _ := env["name"].(string)
					if name == "" {
						continue
					}
					val, hasValue := env["value"]
					vf, hasFrom := env["valueFrom"]
					if hasValue && !hasFrom {
						vStr := fmt.Sprintf("%v", val)
						if looksLikeSecret(name, vStr) {
							return &scanner.Finding{
								RuleID:   "plaintext-env-secret",
								Severity: scanner.High,
								Message:  fmt.Sprintf("Plaintext value for %s may contain sensitive data", name),
								Category: "best-practices",
							}
						}
					}
					_ = vf
				}
			}
		}
		return nil
	},
}

func looksLikeSecret(name, value string) bool {
	lower := strings.ToLower(name)
	if strings.Contains(lower, "pass") || strings.Contains(lower, "secret") || strings.Contains(lower, "token") || strings.Contains(lower, "key") || strings.Contains(lower, "credential") || strings.Contains(lower, "auth") {
		if len(value) > 3 {
			return true
		}
	}
	return false
}
