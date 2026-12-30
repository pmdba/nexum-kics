package Cx

import data.generic.ansible as ansible_lib
import data.generic.common as common_lib

modules := {"azure.azcollection.azure_rm_route", "azure_rm_route"}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := modules[_]
	route := task[module]
	state_status(route) != "absent"
	next_hop_status(route) == "internet"
	destination := destination_status(route)
	destination != "other"
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": search_key(task, module),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review internet route applicability and security-stack traversal",
		"keyActualValue": sprintf("Internet next hop=declared; destination=%s; state=%s. Application scope, effective routing and CAP/VDSS traversal require review.", [destination, state_status(route)]),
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

state_status(route) = "present (default)" {
	object.get(route, "state", null) == null
} else = state {
	state := object.get(route, "state", null)
	{"present", "absent"}[state]
} else = "unknown" {
	true
}

next_hop_status(route) = "internet" {
	{"internet", "Internet"}[object.get(route, "next_hop_type", null)]
} else = "unknown" {
	value := object.get(route, "next_hop_type", null)
	value == null
} else = "unknown" {
	value := object.get(route, "next_hop_type", null)
	is_string(value)
	contains(value, "{{")
} else = "other" {
	true
}

destination_status(route) = "unknown" {
	value := object.get(route, "address_prefix", null)
	not is_string(value)
} else = "unknown" {
	value := route.address_prefix
	is_string(value)
	not net.cidr_is_valid(value)
} else = "default IPv4" {
	value := route.address_prefix
	net.cidr_is_valid(value)
	net.cidr_contains(value, "0.0.0.0")
	net.cidr_contains(value, "255.255.255.255")
} else = "default IPv6" {
	value := route.address_prefix
	net.cidr_is_valid(value)
	net.cidr_contains(value, "::")
	net.cidr_contains(value, "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")
} else = "other" {
	true
}
