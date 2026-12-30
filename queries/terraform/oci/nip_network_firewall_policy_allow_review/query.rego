package Cx

import data.generic.common as common_lib

CxPolicy[result] {
	doc := input.document[i]
	rule := doc.resource.oci_network_firewall_network_firewall_policy_security_rule[name]
	action := action_status(rule)
	action == "allow"
	result := {
		"documentId": doc.id,
		"resourceType": "oci_network_firewall_network_firewall_policy_security_rule",
		"resourceName": name,
		"searchKey": sprintf("oci_network_firewall_network_firewall_policy_security_rule[%s]", [name]),
		"searchLine": common_lib.build_search_line(["resource", "oci_network_firewall_network_firewall_policy_security_rule", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review OCI Network Firewall Policy ALLOW rules against deny-by-default policy",
		"keyActualValue": sprintf("OCI Network Firewall Policy action=%s. NIP V-251368 applicability, complete policy and effective traffic require review.", [action]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	rule := doc.resource.oci_network_firewall_network_firewall_policy_security_rule[name]
	action_status(rule) == "unknown"
	result := {
		"documentId": doc.id,
		"resourceType": "oci_network_firewall_network_firewall_policy_security_rule",
		"resourceName": name,
		"searchKey": sprintf("oci_network_firewall_network_firewall_policy_security_rule[%s]", [name]),
		"searchLine": common_lib.build_search_line(["resource", "oci_network_firewall_network_firewall_policy_security_rule", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review OCI Network Firewall Policy ALLOW rules against deny-by-default policy",
		"keyActualValue": "OCI Network Firewall Policy action is unresolved. NIP V-251368 applicability and effective policy require review.",
	}
}

action_status(rule) = "unknown" {
	not is_string(object.get(rule, "action", null))
} else = "unknown" {
	contains(rule.action, "${")
} else = "unknown" {
	contains(rule.action, "{{")
} else = "unknown" {
	contains(rule.action, "{%")
} else = action {
	action := lower(rule.action)
	action == "allow"
} else = "drop" {
	lower(object.get(rule, "action", "")) == "drop"
} else = "reject" {
	lower(object.get(rule, "action", "")) == "reject"
} else = "inspect" {
	lower(object.get(rule, "action", "")) == "inspect"
} else = "unknown" {
	true
}
