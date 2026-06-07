package rules

import (
	"fmt"
	"github.com/XunowID/kubecure/pkg/scanner"
)

var noReadinessProbeRule = scanner.BaseRule{
	IDVal:   "no-readiness-probe",
	NameVal: "Container has no readiness probe",
	Sev:     scanner.Medium,
	Cat:     "reliability",
	DescVal: "Production containers should define a readiness probe",
	RemediateVal: "Add spec.readinessProbe with httpGet/tcpSocket/exec",
	MatchFn: func(res map[string]interface{}) *scanner.Finding {
		pods := extractPodSpecs(res)
		for _, pod := range pods {
			containers := getContainers(pod)
			for _, c := range containers {
				if _, ok := c["readinessProbe"]; !ok {
					return &scanner.Finding{
						RuleID:   "no-readiness-probe",
						Severity: scanner.Medium,
						Message:  "Container " + getName(c) + " has no readiness probe",
						Category: "reliability",
					}
				}
			}
		}
		return nil
	},
}

var noLivenessProbeRule = scanner.BaseRule{
	IDVal:   "no-liveness-probe",
	NameVal: "Container has no liveness probe",
	Sev:     scanner.Low,
	Cat:     "reliability",
	DescVal: "Production containers should define a liveness probe",
	RemediateVal: "Add spec.livenessProbe with httpGet/tcpSocket/exec",
	MatchFn: func(res map[string]interface{}) *scanner.Finding {
		pods := extractPodSpecs(res)
		for _, pod := range pods {
			containers := getContainers(pod)
			for _, c := range containers {
				if _, ok := c["livenessProbe"]; !ok {
					return &scanner.Finding{
						RuleID:   "no-liveness-probe",
						Severity: scanner.Low,
						Message:  "Container " + getName(c) + " has no liveness probe",
						Category: "reliability",
					}
				}
			}
		}
		return nil
	},
}

var noResourceRequestsRule = scanner.BaseRule{
	IDVal:   "no-resource-requests",
	NameVal: "Container has no resource requests",
	Sev:     scanner.Medium,
	Cat:     "reliability",
	DescVal: "Resource requests should be set for guaranteed scheduling",
	RemediateVal: "Add resources.requests.cpu/memory",
	MatchFn: func(res map[string]interface{}) *scanner.Finding {
		pods := extractPodSpecs(res)
		for _, pod := range pods {
			containers := getContainers(pod)
			for _, c := range containers {
				resources, _ := c["resources"].(map[string]interface{})
				if resources == nil {
					return &scanner.Finding{
						RuleID:   "no-resource-requests",
						Severity: scanner.Medium,
						Message:  "Container " + getName(c) + " has no resource requests",
						Category: "reliability",
					}
				}
				requests, _ := resources["requests"].(map[string]interface{})
				if requests == nil || (requests["cpu"] == nil && requests["memory"] == nil) {
					return &scanner.Finding{
						RuleID:   "no-resource-requests",
						Severity: scanner.Medium,
						Message:  "Container " + getName(c) + " has no resource requests",
						Category: "reliability",
					}
				}
			}
		}
		return nil
	},
}

var singleReplicaRule = scanner.BaseRule{
	IDVal:   "single-replica",
	NameVal: "Deployment has only one replica",
	Sev:     scanner.Low,
	Cat:     "reliability",
	DescVal: "Production deployments should use multiple replicas for HA",
	RemediateVal: "Set spec.replicas to 2 or more",
	MatchFn: func(res map[string]interface{}) *scanner.Finding {
		kind, _ := res["kind"].(string)
		if kind != "Deployment" && kind != "StatefulSet" && kind != "ReplicaSet" {
			return nil
		}
		spec, _ := res["spec"].(map[string]interface{})
		if spec == nil {
			return nil
		}
		replicas := 1 // k8s default
		if r, ok := spec["replicas"].(int); ok {
			replicas = r
		} else if r, ok := spec["replicas"].(float64); ok {
			replicas = int(r)
		}
		if replicas <= 1 {
			return &scanner.Finding{
				RuleID:   "single-replica",
				Severity: scanner.Low,
				Message:  fmt.Sprintf("%s has only single replica (replicas=%d)", kind, replicas),
				Category: "reliability",
			}
		}
		return nil
	},
}
