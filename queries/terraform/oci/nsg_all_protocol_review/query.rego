package Cx

import data.generic.common as common_lib

CxPolicy[result] {
	doc := input.document[i]
	rule := doc.resource.oci_core_network_security_group_security_rule[name]
	protocol := protocol_status(rule)
	protocol != "specific"
	result := {
		"documentId": doc.id,
		"resourceType": "oci_core_network_security_group_security_rule",
		"resourceName": name,
		"searchKey": sprintf("oci_core_network_security_group_security_rule[%s]", [name]),
		"searchLine": common_lib.build_search_line(["resource", "oci_core_network_security_group_security_rule", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review traffic scope and effective restrictions",
		"keyActualValue": sprintf("Direction=%s; protocol=%s. Boundary applicability and traffic separation require review.", [direction_status(rule), protocol]),
	}
}

direction_status(rule) = direction {
	direction := object.get(rule, "direction", null)
	{"INGRESS", "EGRESS"}[direction]
} else = "unknown" {
	true
}

protocol_status(rule) = "all" {
	object.get(rule, "protocol", null) == "all"
} else = "specific" {
	value := object.get(rule, "protocol", null)
	is_string(value)
	regex.match("^[0-9]+$", value)
	number := to_number(value)
	number >= 0
	number <= 255
} else = "unknown" {
	true
}
