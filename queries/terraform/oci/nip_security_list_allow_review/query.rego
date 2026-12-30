package Cx

import data.generic.common as common_lib

CxPolicy[result] {
	doc := input.document[i]
	list := doc.resource.oci_core_security_list[name]
	rule_group := rule_groups[_]
	rules := rule_items(list, rule_group)
	rule := rules[index]
	is_object(rule)
	result := {
		"documentId": doc.id,
		"resourceType": "oci_core_security_list",
		"resourceName": name,
		"searchKey": sprintf("oci_core_security_list[%s].%s[%d]", [name, rule_group, index]),
		"searchLine": common_lib.build_search_line(["resource", "oci_core_security_list", name, rule_group, index], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared allow rules against deny-by-default policy",
		"keyActualValue": sprintf("OCI security-list %s rule declares an allow entry; protocol=%s. NIP V-251368 applicability, complete policy and effective traffic require review.", [direction_status(rule_group), protocol_status(rule)]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	list := doc.resource.oci_core_security_list[name]
	rule_group := rule_groups[_]
	dynamic := object.get(list, "dynamic", {})
	common_lib.valid_key(dynamic, rule_group)
	result := {
		"documentId": doc.id,
		"resourceType": "oci_core_security_list",
		"resourceName": name,
		"searchKey": sprintf("oci_core_security_list[%s].%s", [name, rule_group]),
		"searchLine": common_lib.build_search_line(["resource", "oci_core_security_list", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared allow rules against deny-by-default policy",
		"keyActualValue": sprintf("OCI security-list %s rules are dynamic and unresolved. NIP V-251368 applicability and effective policy require review.", [direction_status(rule_group)]),
	}
}

rule_groups := {"ingress_security_rules", "egress_security_rules"}

rule_items(list, rule_group) = items {
	rules := object.get(list, rule_group, null)
	is_object(rules)
	items := [rules]
} else = items {
	rules := object.get(list, rule_group, null)
	is_array(rules)
	items := rules
} else = [] {
	true
}

direction_status(rule_group) = "ingress" {
	rule_group == "ingress_security_rules"
} else = "egress" {
	rule_group == "egress_security_rules"
}

protocol_status(rule) = protocol {
	protocol := object.get(rule, "protocol", null)
	is_string(protocol)
	not contains(protocol, "${")
} else = "unknown" {
	true
}
