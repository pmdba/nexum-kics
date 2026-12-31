package Cx

import data.generic.common as common_lib

CxPolicy[result] {
	doc := input.document[i]
	rule := doc.resource.oci_network_firewall_network_firewall_policy_security_rule[name]
	action := action_status(rule)
	{"inspect", "unknown"}[action]
	result := {
		"documentId": doc.id,
		"resourceType": "oci_network_firewall_network_firewall_policy_security_rule",
		"resourceName": name,
		"searchKey": sprintf("oci_network_firewall_network_firewall_policy_security_rule[%s]", [name]),
		"searchLine": common_lib.build_search_line(["resource", "oci_network_firewall_network_firewall_policy_security_rule", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared intrusion inspection coverage",
		"keyActualValue": sprintf("OCI Network Firewall rule action=%s; inspection=%s. NIP V-251338 and V-251367 applicability, DPI capability, monitored traffic and effective deployment require review.", [action, inspection_status(rule, action)]),
	}
}

action_status(rule) = "inspect" {
	upper(object.get(rule, "action", "")) == "INSPECT"
} else = "other" {
	{"ALLOW", "DROP", "REJECT"}[upper(object.get(rule, "action", ""))]
} else = "unknown" {
	true
}

inspection_status(rule, action) = "unknown" {
	action == "unknown"
} else = mode {
	value := upper(object.get(rule, "inspection", ""))
	{"INTRUSION_DETECTION", "INTRUSION_PREVENTION"}[value]
	mode := lower(value)
} else = "unknown" {
	true
}
