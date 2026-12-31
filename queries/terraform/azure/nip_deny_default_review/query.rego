package Cx

import data.generic.common as common_lib

CxPolicy[result] {
	doc := input.document[i]
	rule := doc.resource.azurerm_network_security_rule[name]
	access := access_status(rule)
	access != "Deny"
	result := {
		"documentId": doc.id,
		"resourceType": "azurerm_network_security_rule",
		"resourceName": name,
		"searchKey": sprintf("azurerm_network_security_rule[%s]", [name]),
		"searchLine": common_lib.build_search_line(["resource", "azurerm_network_security_rule", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared allow rules against deny-by-default policy",
		"keyActualValue": sprintf("Azure network-security rule access=%s; direction=%s. NIP V-251368 requires deny-by-default at the enclave perimeter; applicability, complete policy and effective traffic require review.", [access, direction_status(rule)]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	group := doc.resource.azurerm_network_security_group[name]
	rule := security_rule_items(group)[index]
	is_object(rule)
	access := access_status(rule)
	access != "Deny"
	result := {
		"documentId": doc.id,
		"resourceType": "azurerm_network_security_group",
		"resourceName": name,
		"searchKey": sprintf("azurerm_network_security_group[%s].security_rule[%d]", [name, index]),
		"searchLine": common_lib.build_search_line(["resource", "azurerm_network_security_group", name, "security_rule", index], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared allow rules against deny-by-default policy",
		"keyActualValue": sprintf("Azure inline network-security rule access=%s; direction=%s. NIP V-251368 applicability and effective policy require review.", [access, direction_status(rule)]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	group := doc.resource.azurerm_network_security_group[name]
	dynamic := object.get(group, "dynamic", {})
	common_lib.valid_key(dynamic, "security_rule")
	result := {
		"documentId": doc.id,
		"resourceType": "azurerm_network_security_group",
		"resourceName": name,
		"searchKey": sprintf("azurerm_network_security_group[%s].dynamic.security_rule", [name]),
		"searchLine": common_lib.build_search_line(["resource", "azurerm_network_security_group", name, "dynamic", "security_rule"], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared allow rules against deny-by-default policy",
		"keyActualValue": "Dynamic Azure security-rule configuration is unresolved. NIP V-251368 applicability and effective policy require review.",
	}
}

security_rule_items(group) = items {
	is_object(group.security_rule)
	items := [group.security_rule]
} else = items {
	is_array(group.security_rule)
	items := group.security_rule
} else = [] {
	true
}

access_status(rule) = "Allow" {
	object.get(rule, "access", null) == "Allow"
} else = "Deny" {
	object.get(rule, "access", null) == "Deny"
} else = "unknown" {
	true
}

direction_status(rule) = direction {
	direction := object.get(rule, "direction", null)
	{"Inbound", "Outbound"}[direction]
} else = "unknown" {
	true
}
