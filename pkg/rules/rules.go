package rules

import (
	"github.com/XunowID/kubecure/pkg/scanner"
)

func All(skip map[string]bool) []scanner.Rule {
	all := []scanner.Rule{
		// Security (5)
		&privilegedRule,
		&hostPIDRule,
		&runAsRootRule,
		&noPortsRule,
		&noLimitsRule,
		// Reliability (4)
		&noReadinessProbeRule,
		&noLivenessProbeRule,
		&noResourceRequestsRule,
		&singleReplicaRule,
		// Best Practices (3)
		&latestTagRule,
		&noPullPolicyRule,
		&plaintextEnvRule,
		// Deprecation (3)
		&deprecatedAPIRule,
		&noAppLabelRule,
		&noTierLabelRule,
	}

	var filtered []scanner.Rule
	for _, r := range all {
		if !skip[r.ID()] {
			filtered = append(filtered, r)
		}
	}
	return filtered
}
