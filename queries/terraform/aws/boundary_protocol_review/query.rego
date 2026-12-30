package Cx

import data.generic.common as common_lib

directions := {
	"aws_vpc_security_group_ingress_rule": "inbound",
	"aws_vpc_security_group_egress_rule": "outbound",
}

CxPolicy[result] {
	doc := input.document[i]
	resource_type := object.keys(directions)[_]
	rule := doc.resource[resource_type][name]
	protocol := protocol_status(rule)
	protocol != "other"
	result := {
		"documentId": doc.id,
		"resourceType": resource_type,
		"resourceName": name,
		"searchKey": sprintf("%s[%s]", [resource_type, name]),
		"searchLine": common_lib.build_search_line(["resource", resource_type, name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review boundary traffic applicability and restrictions",
		"keyActualValue": sprintf("Direction=%s; protocol=%s; configuration=%s. BCAP/ICAP applicability and effective security stack require review.", [directions[resource_type], protocol, configuration_status(rule)]),
	}
}

valid_protocol_number(value) {
	is_string(value)
	regex.match("^[0-9]+$", value)
	number := to_number(value)
	number >= 0
	number <= 255
} {
	is_number(value)
	value >= 0
	value <= 255
	floor(value) == value
}

protocol_status(rule) = "not declared" {
	object.get(rule, "ip_protocol", null) == null
} else = "all" {
	value := object.get(rule, "ip_protocol", null)
	value == "-1"
} else = "all" {
	object.get(rule, "ip_protocol", null) == -1
} else = "other" {
	value := object.get(rule, "ip_protocol", null)
	{"tcp", "udp", "icmp", "icmpv6"}[value]
} else = "other" {
	valid_protocol_number(object.get(rule, "ip_protocol", null))
} else = "unknown" {
	true
}

configuration_status(rule) = "unknown" {
	protocol_status(rule) != "all"
} else = "unknown" {
	object.get(rule, "from_port", null) != null
} else = "unknown" {
	object.get(rule, "to_port", null) != null
} else = "statically declared" {
	true
}
