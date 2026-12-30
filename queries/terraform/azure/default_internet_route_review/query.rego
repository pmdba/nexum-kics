package Cx

import data.generic.common as common_lib

CxPolicy[result] {
	doc := input.document[i]
	route := doc.resource.azurerm_route[name]
	next_hop_status(route) == "Internet"
	destination := destination_status(route)
	destination != "other"
	result := {
		"documentId": doc.id,
		"resourceType": "azurerm_route",
		"resourceName": name,
		"searchKey": sprintf("azurerm_route[%s]", [name]),
		"searchLine": common_lib.build_search_line(["resource", "azurerm_route", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review internet route applicability and security-stack traversal",
		"keyActualValue": sprintf("Internet next hop=declared; destination=%s. Application scope, effective routing and CAP/VDSS traversal require review.", [destination]),
	}
}

next_hop_status(route) = "Internet" {
	{"Internet", "internet"}[object.get(route, "next_hop_type", null)]
} else = "unknown" {
	value := object.get(route, "next_hop_type", null)
	value == null
} else = "unknown" {
	value := object.get(route, "next_hop_type", null)
	is_string(value)
	contains(value, "${")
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
