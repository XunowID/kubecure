package rules

import (
	"fmt"
	"github.com/XunowID/kubecure/pkg/scanner"
	"strings"
)

// Common deprecated API versions
var deprecatedAPIVersions = map[string][]string{
	"apps/v1beta1":             {"apps/v1"},
	"apps/v1beta2":             {"apps/v1"},
	"extensions/v1beta1":       {"apps/v1", "networking.k8s.io/v1", "policy/v1"},
	"networking.k8s.io/v1beta1": {"networking.k8s.io/v1"},
	"rbac.authorization.k8s.io/v1beta1": {"rbac.authorization.k8s.io/v1"},
	"autoscaling/v2beta1":      {"autoscaling/v2"},
	"autoscaling/v2beta2":      {"autoscaling/v2"},
	"batch/v1beta1":            {"batch/v1"},
	"policy/v1beta1":           {"policy/v1"},
	"node.k8s.io/v1beta1":      {"node.k8s.io/v1"},
	"storage.k8s.io/v1beta1":   {"storage.k8s.io/v1"},
}

var deprecatedAPIRule = scanner.BaseRule{
	IDVal:   "deprecated-api-version",
	NameVal: "Resource uses deprecated API version",
	Sev:     scanner.Low,
	Cat:     "deprecation",
	DescVal: "Resource uses a deprecated Kubernetes API version",
	RemediateVal: "Migrate to the recommended API version for this resource type",
	MatchFn: func(res map[string]interface{}) *scanner.Finding {
		apiVersion, _ := res["apiVersion"].(string)
		if apiVersion == "" {
			return nil
		}
		if replacement, ok := deprecatedAPIVersions[apiVersion]; ok {
			kind, _ := res["kind"].(string)
			return &scanner.Finding{
				RuleID:   "deprecated-api-version",
				Severity: scanner.Low,
				Message:  fmt.Sprintf("%s uses deprecated API version %s (use %s)", kind, apiVersion, strings.Join(replacement, ", ")),
				Category: "deprecation",
			}
		}
		return nil
	},
}

var noAppLabelRule = scanner.BaseRule{
	IDVal:   "no-app-label",
	NameVal: "Resource missing 'app' label",
	Sev:     scanner.Low,
	Cat:     "deprecation",
	DescVal: "Resources should have an 'app' label for identification",
	RemediateVal: "Add metadata.labels.app to the resource",
	MatchFn: func(res map[string]interface{}) *scanner.Finding {
		meta, _ := res["metadata"].(map[string]interface{})
		if meta == nil {
			return nil
		}
		labels, _ := meta["labels"].(map[string]interface{})
		if labels == nil {
			return &scanner.Finding{
				RuleID:   "no-app-label",
				Severity: scanner.Low,
				Message:  "Resource has no labels",
				Category: "deprecation",
			}
		}
		if _, ok := labels["app"]; !ok {
			kind, _ := res["kind"].(string)
			return &scanner.Finding{
				RuleID:   "no-app-label",
				Severity: scanner.Low,
				Message:  fmt.Sprintf("%s missing 'app' label", kind),
				Category: "deprecation",
			}
		}
		return nil
	},
}

var noTierLabelRule = scanner.BaseRule{
	IDVal:   "no-tier-label",
	NameVal: "Resource missing 'tier' label",
	Sev:     scanner.Info,
	Cat:     "deprecation",
	DescVal: "Resources should have a 'tier' label for categorization",
	RemediateVal: "Add metadata.labels.tier (e.g., 'frontend', 'backend', 'cache')",
	MatchFn: func(res map[string]interface{}) *scanner.Finding {
		meta, _ := res["metadata"].(map[string]interface{})
		if meta == nil {
			return nil
		}
		labels, _ := meta["labels"].(map[string]interface{})
		if labels == nil {
			return nil // already caught by no-app-label
		}
		if _, ok := labels["tier"]; !ok {
			kind, _ := res["kind"].(string)
			return &scanner.Finding{
				RuleID:   "no-tier-label",
				Severity: scanner.Info,
				Message:  fmt.Sprintf("%s missing 'tier' label", kind),
				Category: "deprecation",
			}
		}
		return nil
	},
}
