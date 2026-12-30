package Cx

import data.generic.common as common_lib

CxPolicy[result] {
	doc := input.document[i]
	policy := doc.resource.azurerm_firewall_policy[name]
	status := idps_status(policy)
	result := {
		"documentId": doc.id,
		"resourceType": "azurerm_firewall_policy",
		"resourceName": name,
		"searchKey": sprintf("azurerm_firewall_policy[%s]", [name]),
		"searchLine": common_lib.build_search_line(["resource", "azurerm_firewall_policy", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review intrusion detection and prevention coverage for this policy",
		"keyActualValue": sprintf("%s; base_policy_id=%v; sku=%v. Parent policy or other IDPS controls may apply.", [status, object.get(policy, "base_policy_id", "not declared"), object.get(policy, "sku", "Standard")]),
	}
}

idps_status(policy) = "Intrusion detection configuration is unresolved" {
	dynamic := object.get(policy, "dynamic", {})
	common_lib.valid_key(dynamic, "intrusion_detection")
} else = "Intrusion detection mode is not declared; effective mode is unknown" {
	not common_lib.valid_key(policy, "intrusion_detection")
} else = "Intrusion detection configuration is unresolved" {
	detection := policy.intrusion_detection
	not is_object(detection)
} else = "Intrusion detection mode is not declared; effective mode is unknown" {
	detection := policy.intrusion_detection
	not common_lib.valid_key(detection, "mode")
} else = "Intrusion detection mode is explicitly Off" {
	policy.intrusion_detection.mode == "Off"
} else = "Intrusion detection mode is explicitly Alert" {
	policy.intrusion_detection.mode == "Alert"
} else = "Intrusion detection mode is unresolved" {
	mode := policy.intrusion_detection.mode
	mode != "Deny"
	mode != "Off"
	mode != "Alert"
}
