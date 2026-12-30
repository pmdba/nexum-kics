package Cx

import data.generic.common as common_lib

CxPolicy[result] {
	doc := input.document[i]
	log := doc.resource.azurerm_network_watcher_flow_log[name]
	status := enabled_status(log)
	status != "enabled"
	result := {
		"documentId": doc.id,
		"resourceType": "azurerm_network_watcher_flow_log",
		"resourceName": name,
		"searchKey": sprintf("azurerm_network_watcher_flow_log[%s]", [name]),
		"searchLine": common_lib.build_search_line(["resource", "azurerm_network_watcher_flow_log", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review applicable monitoring and protection",
		"keyActualValue": sprintf("Flow logging=%s; target and direction require review. Continuous monitoring and protection are not established.", [status]),
	}
}

enabled_status(log) = "disabled" {
	object.get(log, "enabled", null) == false
} else = "enabled" {
	object.get(log, "enabled", null) == true
} else = "unknown" {
	true
}
