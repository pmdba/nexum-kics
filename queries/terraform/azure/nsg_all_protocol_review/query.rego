package Cx

import data.generic.common as common_lib

CxPolicy[result] {
	doc := input.document[i]
	rule := doc.resource.azurerm_network_security_rule[name]
	access_status(rule) != "Deny"
	protocol_status(rule) != "specific"
	result := {
		"documentId": doc.id,
		"resourceType": "azurerm_network_security_rule",
		"resourceName": name,
		"searchKey": sprintf("azurerm_network_security_rule[%s]", [name]),
		"searchLine": common_lib.build_search_line(["resource", "azurerm_network_security_rule", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review traffic scope and effective restrictions",
		"keyActualValue": sprintf("Direction=%s; access=%s; protocol=%s. Boundary applicability and traffic separation require review.", [direction_status(rule), access_status(rule), protocol_status(rule)]),
	}
}

direction_status(rule) = direction {
	direction := object.get(rule, "direction", null)
	{"Inbound", "Outbound"}[direction]
} else = "unknown" {
	true
}

access_status(rule) = access {
	access := object.get(rule, "access", null)
	{"Allow", "Deny"}[access]
} else = "unknown" {
	true
}

protocol_status(rule) = "all" {
	object.get(rule, "protocol", null) == "*"
} else = "specific" {
	protocol := object.get(rule, "protocol", null)
	{"Tcp", "Udp", "Icmp", "Esp", "Ah"}[protocol]
} else = "unknown" {
	true
}
