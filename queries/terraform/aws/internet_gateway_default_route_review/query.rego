package Cx

import data.generic.common as common_lib

CxPolicy[result] {
	doc := input.document[i]
	route := doc.resource.aws_route[name]
	internet_gateway(object.get(route, "gateway_id", null))
	destination := destination_status(route)
	destination != "other"
	result := {
		"documentId": doc.id,
		"resourceType": "aws_route",
		"resourceName": name,
		"searchKey": sprintf("aws_route[%s]", [name]),
		"searchLine": common_lib.build_search_line(["resource", "aws_route", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review internet route applicability and security-stack traversal",
		"keyActualValue": sprintf("Internet gateway target=declared; destination=%s. Application scope, effective routing and CAP/VDSS traversal require review.", [destination]),
	}
}

internet_gateway(value) {
	is_string(value)
	regex.match("^igw-([0-9a-f]{8}|[0-9a-f]{17})$", value)
} {
	is_string(value)
	regex.match("^\\$\\{aws_internet_gateway\\.[A-Za-z0-9_-]+\\.id\\}$", value)
}

destinations(route) = values {
	values := [value |
		key := ["destination_cidr_block", "destination_ipv6_cidr_block", "destination_prefix_list_id"][_]
		value := object.get(route, key, null)
		value != null
	]
}

destination_status(route) = "unknown" {
	count(destinations(route)) != 1
} else = "unknown" {
	object.get(route, "destination_prefix_list_id", null) != null
} else = "default IPv4" {
	value := object.get(route, "destination_cidr_block", null)
	is_string(value)
	net.cidr_is_valid(value)
	net.cidr_contains(value, "0.0.0.0/0")
} else = "default IPv6" {
	value := object.get(route, "destination_ipv6_cidr_block", null)
	is_string(value)
	net.cidr_is_valid(value)
	net.cidr_contains(value, "::/0")
} else = "other" {
	value := object.get(route, "destination_cidr_block", null)
	is_string(value)
	net.cidr_is_valid(value)
	net.cidr_contains("0.0.0.0/0", value)
} else = "other" {
	value := object.get(route, "destination_ipv6_cidr_block", null)
	is_string(value)
	net.cidr_is_valid(value)
	net.cidr_contains("::/0", value)
} else = "unknown" {
	true
}
