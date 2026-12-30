package Cx

import data.generic.common as common_lib

CxPolicy[result] {
	doc := input.document[i]
	route := doc.resource.google_compute_route[name]
	target := target_status(route)
	target != "other"
	destination := destination_status(route)
	destination != "other"
	result := {
		"documentId": doc.id,
		"resourceType": "google_compute_route",
		"resourceName": name,
		"searchKey": sprintf("google_compute_route[%s]", [name]),
		"searchLine": common_lib.build_search_line(["resource", "google_compute_route", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review internet route applicability and security-stack traversal",
		"keyActualValue": sprintf("Internet gateway=%s; destination=%s. Application scope, effective routing and CAP/VDSS traversal require review.", [target, destination]),
	}
}

target_status(route) = "declared" {
	value := object.get(route, "next_hop_gateway", null)
	is_string(value)
	contains(value, "default-internet-gateway")
	not contains(value, "${")
	not contains(value, "{{")
} else = "unknown" {
	value := object.get(route, "next_hop_gateway", null)
	value == null
	not has_other_target(route)
} else = "unknown" {
	value := object.get(route, "next_hop_gateway", null)
	is_string(value)
	contains(value, "${")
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
