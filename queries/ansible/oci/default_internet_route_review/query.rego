package Cx

import data.generic.ansible as ansible_lib
import data.generic.common as common_lib

modules := {"oracle.oci.oci_network_route_table", "oci_network_route_table"}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := modules[_]
	table := task[module]
	state_status(table) != "absent"
	rules := route_rules(table)
	rule := rules[index]
	target := target_status(rule)
	target != "other"
	destination := destination_status(rule)
	destination != "other"
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.route_rules[%d]", [search_key(task, module), index]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module, "route_rules", index])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review internet route applicability and security-stack traversal",
		"keyActualValue": sprintf("Internet gateway=%s; destination=%s; state=%s. Application scope, effective routing and CAP/VDSS traversal require review.", [target, destination, state_status(table)]),
	}
}

search_key(task, module) = key {
	name := object.get(task, "name", "")
	is_string(name)
	name != ""
	key := sprintf("name={{%s}}.{{%s}}", [name, module])
} else = key {
	key := sprintf("{{%s}}", [module])
}

state_status(table) = "present (default)" {
	object.get(table, "state", null) == null
} else = state {
	state := object.get(table, "state", null)
	{"present", "absent"}[state]
} else = "unknown" {
	true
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
	contains(value, "oci_network_internet_gateway.")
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
	contains(value, "{{")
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
