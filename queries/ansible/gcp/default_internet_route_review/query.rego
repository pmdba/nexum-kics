package Cx

import data.generic.ansible as ansible_lib
import data.generic.common as common_lib

modules := {"google.cloud.gcp_compute_route", "gcp_compute_route"}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := modules[_]
	route := task[module]
	state_status(route) != "absent"
	target := target_status(route)
	target != "other"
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
		"keyActualValue": sprintf("Internet gateway=%s; destination=%s; state=%s. Application scope, effective routing and CAP/VDSS traversal require review.", [target, destination, state_status(route)]),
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

target_status(route) = "declared" {
	value := object.get(route, "next_hop_gateway", null)
	is_string(value)
	contains(value, "default-internet-gateway")
	not contains(value, "{{")
	not contains(value, "{%")
	not contains(value, "{#")
} else = "unknown" {
	value := object.get(route, "next_hop_gateway", null)
	value == null
	not has_other_target(route)
} else = "unknown" {
	value := object.get(route, "next_hop_gateway", null)
	is_string(value)
	contains(value, "{{")
} else = "other" {
	true
}

has_key(obj, key) {
	is_object(obj)
	object.keys(obj)[_] == key
}

has_other_target(route) {
	key := {"next_hop_instance", "next_hop_ip", "next_hop_vpn_tunnel", "next_hop_ilb"}[_]
	has_key(route, key)
	object.get(route, key, null) != null
}

destination_status(route) = "unknown" {
	value := object.get(route, "dest_range", null)
	not is_string(value)
} else = "unknown" {
	value := route.dest_range
	is_string(value)
	not net.cidr_is_valid(value)
} else = "default IPv4" {
	value := route.dest_range
	net.cidr_is_valid(value)
	net.cidr_contains(value, "0.0.0.0")
	net.cidr_contains(value, "255.255.255.255")
} else = "other" {
	true
}
