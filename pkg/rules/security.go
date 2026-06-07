package rules

import (
	"fmt"
	"github.com/XunowID/kubecure/pkg/scanner"
)

var privilegedRule = scanner.BaseRule{
	IDVal:   "container-privileged",
	NameVal: "Container runs in privileged mode",
	Sev:     scanner.Critical,
	Cat:     "security",
	DescVal: "Containers should not run with privileged: true",
	RemediateVal: "Set securityContext.privileged: false",
	MatchFn: func(res map[string]interface{}) *scanner.Finding {
		pods := extractPodSpecs(res)
		for _, pod := range pods {
			containers := getContainers(pod)
			for _, c := range containers {
				sc, _ := c["securityContext"].(map[string]interface{})
				if sc != nil {
					if p, ok := sc["privileged"].(bool); ok && p {
						return &scanner.Finding{
							RuleID:   "container-privileged",
							Severity: scanner.Critical,
							Message:  "Container runs in privileged mode",
							Category: "security",
						}
					}
				}
			}
		}
		return nil
	},
}

var hostPIDRule = scanner.BaseRule{
	IDVal:   "host-pid",
	NameVal: "Pod uses host PID namespace",
	Sev:     scanner.High,
	Cat:     "security",
	DescVal: "Pods should not share the host PID namespace",
	RemediateVal: "Remove spec.hostPID: true",
	MatchFn: func(res map[string]interface{}) *scanner.Finding {
		kind, _ := res["kind"].(string)
		if kind != "Pod" && kind != "Deployment" && kind != "DaemonSet" && kind != "StatefulSet" && kind != "Job" && kind != "CronJob" {
			return nil
		}
		spec, _ := res["spec"].(map[string]interface{})
		if kind != "Pod" {
			tpl, _ := spec["template"].(map[string]interface{})
			if tpl != nil {
				spec, _ = tpl["spec"].(map[string]interface{})
			}
		}
		if spec != nil {
			if hp, ok := spec["hostPID"].(bool); ok && hp {
				return &scanner.Finding{
					RuleID:   "host-pid",
					Severity: scanner.High,
					Message:  "Pod shares host PID namespace",
					Category: "security",
				}
			}
		}
		return nil
	},
}

var runAsRootRule = scanner.BaseRule{
	IDVal:   "run-as-root",
	NameVal: "Container may run as root",
	Sev:     scanner.High,
	Cat:     "security",
	DescVal: "Container should set runAsNonRoot: true",
	RemediateVal: "Set securityContext.runAsNonRoot: true",
	MatchFn: func(res map[string]interface{}) *scanner.Finding {
		pods := extractPodSpecs(res)
		for _, pod := range pods {
			containers := getContainers(pod)
			for _, c := range containers {
				sc, _ := c["securityContext"].(map[string]interface{})
				if sc != nil {
					if rnr, ok := sc["runAsNonRoot"].(bool); ok && rnr {
						return nil // explicitly set, ok
					}
				}
				// Check pod-level security context
				psc, _ := pod["securityContext"].(map[string]interface{})
				if psc != nil {
					if rnr, ok := psc["runAsNonRoot"].(bool); ok && rnr {
						return nil
					}
				}
				return &scanner.Finding{
					RuleID:   "run-as-root",
					Severity: scanner.High,
					Message:  fmt.Sprintf("Container %s may run as root", getName(c)),
					Category: "security",
				}
			}
		}
		return nil
	},
}

var noPortsRule = scanner.BaseRule{
	IDVal:   "container-no-ports",
	NameVal: "Container has no ports defined",
	Sev:     scanner.Medium,
	Cat:     "security",
	DescVal: "Container should expose ports explicitly",
	RemediateVal: "Add ports: - containerPort: <port>",
	MatchFn: func(res map[string]interface{}) *scanner.Finding {
		pods := extractPodSpecs(res)
		for _, pod := range pods {
			containers := getContainers(pod)
			for _, c := range containers {
				ports, _ := c["ports"].([]interface{})
				if len(ports) == 0 {
					return &scanner.Finding{
						RuleID:   "container-no-ports",
						Severity: scanner.Medium,
						Message:  fmt.Sprintf("Container %s has no ports defined", getName(c)),
						Category: "security",
					}
				}
			}
		}
		return nil
	},
}

var noLimitsRule = scanner.BaseRule{
	IDVal:   "no-resource-limits",
	NameVal: "Container has no resource limits",
	Sev:     scanner.Medium,
	Cat:     "security",
	DescVal: "Resource limits should be set to prevent resource starvation",
	RemediateVal: "Add resources.limits.cpu/memory",
	MatchFn: func(res map[string]interface{}) *scanner.Finding {
		pods := extractPodSpecs(res)
		for _, pod := range pods {
			containers := getContainers(pod)
			for _, c := range containers {
				resources, _ := c["resources"].(map[string]interface{})
				if resources == nil {
					return &scanner.Finding{
						RuleID:   "no-resource-limits",
						Severity: scanner.Medium,
						Message:  fmt.Sprintf("Container %s has no resource limits", getName(c)),
						Category: "security",
					}
				}
				limits, _ := resources["limits"].(map[string]interface{})
				if limits == nil || (limits["cpu"] == nil && limits["memory"] == nil) {
					return &scanner.Finding{
						RuleID:   "no-resource-limits",
						Severity: scanner.Medium,
						Message:  fmt.Sprintf("Container %s has no resource limits", getName(c)),
						Category: "security",
					}
				}
			}
		}
		return nil
	},
}

// helpers
func extractPodSpecs(res map[string]interface{}) []map[string]interface{} {
	kind, _ := res["kind"].(string)
	spec, _ := res["spec"].(map[string]interface{})
	if spec == nil {
		return nil
	}

	switch kind {
	case "Pod":
		return []map[string]interface{}{spec}
	case "Deployment", "DaemonSet", "StatefulSet", "Job":
		tpl, _ := spec["template"].(map[string]interface{})
		if tpl != nil {
			ts, _ := tpl["spec"].(map[string]interface{})
			if ts != nil {
				return []map[string]interface{}{ts}
			}
		}
	case "CronJob":
		jb, _ := spec["jobTemplate"].(map[string]interface{})
		if jb != nil {
			js, _ := jb["spec"].(map[string]interface{})
			if js != nil {
				tpl, _ := js["template"].(map[string]interface{})
				if tpl != nil {
					ts, _ := tpl["spec"].(map[string]interface{})
					if ts != nil {
						return []map[string]interface{}{ts}
					}
				}
			}
		}
	}
	return nil
}

func getContainers(spec map[string]interface{}) []map[string]interface{} {
	var result []map[string]interface{}
	for _, key := range []string{"containers", "initContainers"} {
		cs, _ := spec[key].([]interface{})
		for _, c := range cs {
			if cm, ok := c.(map[string]interface{}); ok {
				result = append(result, cm)
			}
		}
	}
	return result
}

func getName(m map[string]interface{}) string {
	if n, ok := m["name"].(string); ok {
		return n
	}
	return "unknown"
}
