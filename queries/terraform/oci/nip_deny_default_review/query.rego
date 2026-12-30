package Cx

import data.generic.common as common_lib

CxPolicy[result] {
	doc := input.document[i]
	group := doc.resource.oci_core_network_security_group_security_rule[name]
	rule := rule_items(group)[index]
	is_object(rule)
	result := {
		"documentId": doc.id,
		"resourceType": "oci_core_network_security_group_security_rule",
		"resourceName": name,
		"searchKey": sprintf("oci_core_network_security_group_security_rule[%s].security_rules[%d]", [name, index]),
		"searchLine": common_lib.build_search_line(["resource", "oci_core_network_security_group_security_rule", name, "security_rules", index], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared allow rules against deny-by-default policy",
		"keyActualValue": sprintf("Declared OCI NSG allow rule; direction=%s; protocol=%s. NIP V-251368 requires deny-by-default at the enclave perimeter; applicability, complete policy and effective traffic require review.", [direction_status(rule), protocol_status(rule)]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	group := doc.resource.oci_core_network_security_group_security_rule[name]
	unresolved_rules(group)
	result := {
		"documentId": doc.id,
		"resourceType": "oci_core_network_security_group_security_rule",
		"resourceName": name,
		"searchKey": sprintf("oci_core_network_security_group_security_rule[%s].security_rules", [name]),
		"searchLine": common_lib.build_search_line(["resource", "oci_core_network_security_group_security_rule", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared allow rules against deny-by-default policy",
		"keyActualValue": "OCI NSG security-rule configuration is unresolved. NIP V-251368 applicability and effective policy require review.",
	}
}

rule_items(group) = items {
	is_object(group.security_rules)
	items := [group.security_rules]
} else = items {
	is_array(group.security_rules)
	items := group.security_rules
} else = [] {
	true
}

unresolved_rules(group) {
	dynamic := object.get(group, "dynamic", {})
	common_lib.valid_key(dynamic, "security_rules")
} {
	has_key(group, "security_rules")
	not is_array(group.security_rules)
	not is_object(group.security_rules)
} {
	is_array(group.security_rules)
	item := group.security_rules[_]
	not is_object(item)
}

direction_status(rule) = direction {
	direction := object.get(rule, "direction", null)
	{"INGRESS", "EGRESS"}[direction]
} else = "unknown" {
	true
}

protocol_status(rule) = protocol {
	protocol := object.get(rule, "protocol", null)
	is_string(protocol)
	not contains(protocol, "${")
	not contains(protocol, "{{")
} else = "unknown" {
	true
}

has_key(obj, key) {
	is_object(obj)
	object.keys(obj)[_] == key
}
