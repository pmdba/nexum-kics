package Cx

import data.generic.common as common_lib

collection_types := {"application_rule_collection", "network_rule_collection"}

CxPolicy[result] {
	doc := input.document[i]
	group := doc.resource.azurerm_firewall_policy_rule_collection_group[name]
	collection_type := collection_types[_]
	collections := collection_items(group, collection_type)
	collection := collections[index]
	is_object(collection)
	action := action_status(collection)
	action != "deny"
	action != "dnat"
	result := {
		"documentId": doc.id,
		"resourceType": "azurerm_firewall_policy_rule_collection_group",
		"resourceName": name,
		"searchKey": sprintf("azurerm_firewall_policy_rule_collection_group[%s].%s[%d]", [name, collection_type, index]),
		"searchLine": common_lib.build_search_line(["resource", "azurerm_firewall_policy_rule_collection_group", name, collection_type], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review Azure Firewall Policy Allow collections against deny-by-default policy",
		"keyActualValue": sprintf("Azure Firewall Policy filter collection action=%s; collection_type=%s. NIP V-251368 applicability, complete policy and effective traffic require review.", [action, collection_type]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	group := doc.resource.azurerm_firewall_policy_rule_collection_group[name]
	walk(group, [path, node])
	is_object(node)
	dynamic := object.get(node, "dynamic", {})
	collection_type := collection_types[_]
	common_lib.valid_key(dynamic, collection_type)
	result := {
		"documentId": doc.id,
		"resourceType": "azurerm_firewall_policy_rule_collection_group",
		"resourceName": name,
		"searchKey": sprintf("azurerm_firewall_policy_rule_collection_group[%s].%s", [name, collection_type]),
		"searchLine": common_lib.build_search_line(["resource", "azurerm_firewall_policy_rule_collection_group", name, collection_type], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review Azure Firewall Policy Allow collections against deny-by-default policy",
		"keyActualValue": sprintf("Azure Firewall Policy %s collection is dynamic and unresolved. NIP V-251368 applicability and effective policy require review.", [collection_type]),
	}
}

collection_items(group, collection_type) = [collection] {
	collection := object.get(group, collection_type, null)
	is_object(collection)
} else = collections {
	collections := object.get(group, collection_type, [])
	is_array(collections)
}

action_status(collection) = "unknown" {
	not is_string(object.get(collection, "action", null))
} else = "unknown" {
	contains(collection.action, "${")
} else = "unknown" {
	contains(collection.action, "{{")
} else = action {
	action := lower(collection.action)
	action == "allow"
} else = "deny" {
	lower(object.get(collection, "action", "")) == "deny"
} else = "dnat" {
	lower(object.get(collection, "action", "")) == "dnat"
} else = "unknown" {
	true
}
