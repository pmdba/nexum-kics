package Cx

import data.generic.common as common_lib

CxPolicy[result] {
	doc := input.document[i]
	rule := doc.resource.google_compute_network_firewall_policy_rule[name]
	action := action_status(rule)
	disabled := disabled_status(rule)
	action != "deny"
	disabled != "true"
	result := {
		"documentId": doc.id,
		"resourceType": "google_compute_network_firewall_policy_rule",
		"resourceName": name,
		"searchKey": sprintf("google_compute_network_firewall_policy_rule[%s]", [name]),
		"searchLine": common_lib.build_search_line(["resource", "google_compute_network_firewall_policy_rule", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review enabled allow rules against deny-by-default policy",
		"keyActualValue": sprintf("Google Cloud Network Firewall Policy action=%s; disabled=%s. NIP V-251368 applicability, complete policy and effective traffic require review.", [action, disabled]),
	}
}

action_status(rule) = "unknown" {
	not is_string(object.get(rule, "action", null))
} else = "unknown" {
	contains(rule.action, "${")
} else = "unknown" {
	contains(rule.action, "{{")
} else = action {
	action := lower(rule.action)
	action == "allow"
} else = "deny" {
	lower(object.get(rule, "action", "")) == "deny"
} else = "unknown" {
	true
}

disabled_status(rule) = "true" {
	object.get(rule, "disabled", false) == true
} else = "false (documented provider default)" {
	object.get(rule, "disabled", false) == false
} else = "unknown" {
	true
}
