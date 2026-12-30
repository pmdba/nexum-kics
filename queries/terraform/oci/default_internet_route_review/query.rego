package Cx

import data.generic.common as common_lib

CxPolicy[result] {
	doc := input.document[i]
	table := doc.resource.oci_core_route_table[name]
	rule := route_rules(table)[index]
	target := target_status(rule)
	target != "other"
	destination := destination_status(rule)
	destination != "other"
	result := {
		"documentId": doc.id,
		"resourceType": "oci_core_route_table",
		"resourceName": name,
		"searchKey": sprintf("oci_core_route_table[%s].route_rules[%d]", [name, index]),
		"searchLine": common_lib.build_search_line(["resource", "oci_core_route_table", name, "route_rules", index], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review internet route applicability and security-stack traversal",
		"keyActualValue": sprintf("Internet gateway=%s; destination=%s. Application scope, effective routing and CAP/VDSS traversal require review.", [target, destination]),
	}
}

route_rules(table) = rules {
	is_array(table.route_rules)
	rules := table.route_rules
} else = rules {
	is_object(table.route_rules)
	rules := [table.route_rules]
} else = []

target_status(rule) = "internet gateway reference" {
	value := object.get(rule, "network_entity_id", null)
	is_string(value)
	contains(value, "oci_core_internet_gateway.")
} else = "internet gateway OCID" {
	value := object.get(rule, "network_entity_id", null)
	is_string(value)
	regex.match("^ocid1\\.internetgateway\\.", value)
} else = "unknown" {
	value := object.get(rule, "network_entity_id", null)
	value == null
} else = "unknown" {
	value := object.get(rule, "network_entity_id", null)
	is_string(value)
	contains(value, "${")
} else = "unknown" {
	not is_object(rule)
} else = "other" {
	true
}

destination_value(rule) = value {
	cidr := object.get(rule, "cidr_block", null)
	destination := object.get(rule, "destination", null)
	cidr != null
	destination != null
	value := "__conflict__"
} else = value {
	cidr := object.get(rule, "cidr_block", null)
	cidr != null
	value := cidr
} else = value {
	value := object.get(rule, "destination", null)
}

destination_status(rule) = "unknown" {
	value := destination_value(rule)
	value == "__conflict__"
} else = "other" {
	object.get(rule, "destination_type", null) == "SERVICE_CIDR_BLOCK"
} else = "unknown" {
	value := destination_value(rule)
	not is_string(value)
} else = "unknown" {
	value := destination_value(rule)
	is_string(value)
	not net.cidr_is_valid(value)
} else = "default IPv4" {
	value := destination_value(rule)
	net.cidr_is_valid(value)
	net.cidr_contains(value, "0.0.0.0")
	net.cidr_contains(value, "255.255.255.255")
} else = "default IPv6" {
	value := destination_value(rule)
	net.cidr_is_valid(value)
	net.cidr_contains(value, "::")
	net.cidr_contains(value, "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")
} else = "other" {
	true
}
