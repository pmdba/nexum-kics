package Cx

import data.generic.common as common_lib

resource_directions := {
	"aws_vpc_security_group_ingress_rule": "inbound",
	"aws_vpc_security_group_egress_rule": "outbound",
	"aws_security_group_rule": "declared rule",
}

CxPolicy[result] {
	doc := input.document[i]
	resource_type := object.keys(resource_directions)[_]
	rule := doc.resource[resource_type][name]
	direction := direction_status(resource_type, rule)
	result := {
		"documentId": doc.id,
		"resourceType": resource_type,
		"resourceName": name,
		"searchKey": sprintf("%s[%s]", [resource_type, name]),
		"searchLine": common_lib.build_search_line(["resource", resource_type, name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared allow rules against deny-by-default policy",
		"keyActualValue": sprintf("Declared AWS security-group allow rule; direction=%s; protocol=%s. NIP V-251368 requires deny-by-default at the enclave perimeter; applicability, complete policy and effective traffic require review.", [direction, protocol_status(rule)]),
	}
}

direction_status(resource_type, rule) = "inbound" {
	resource_type == "aws_vpc_security_group_ingress_rule"
} else = "outbound" {
	resource_type == "aws_vpc_security_group_egress_rule"
} else = direction {
	resource_type == "aws_security_group_rule"
	direction := object.get(rule, "type", "unknown")
	{"ingress", "egress"}[direction]
} else = "unknown" {
	true
}

protocol_status(rule) = "unknown" {
	not is_string(object.get(rule, "ip_protocol", object.get(rule, "protocol", null)))
} else = "unknown" {
	value := object.get(rule, "ip_protocol", object.get(rule, "protocol", null))
	contains(value, "${")
} else = "unknown" {
	value := object.get(rule, "ip_protocol", object.get(rule, "protocol", null))
	contains(value, "{{")
} else = protocol {
	protocol := object.get(rule, "ip_protocol", object.get(rule, "protocol", null))
	is_string(protocol)
}
