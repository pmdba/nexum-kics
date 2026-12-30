package Cx

import data.generic.common as common_lib

CxPolicy[result] {
	doc := input.document[i]
	policy := doc.resource.azurerm_firewall_policy[name]
	review_needed(policy)
	result := {
		"documentId": doc.id,
		"resourceType": "azurerm_firewall_policy",
		"resourceName": name,
		"searchKey": sprintf("azurerm_firewall_policy[%s]", [name]),
		"searchLine": common_lib.build_search_line(["resource", "azurerm_firewall_policy", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review intrusion detection exceptions for this policy",
		"keyActualValue": sprintf("Traffic bypass=%s; Off or Alert signature override=%s; unresolved exceptions=%s; base_policy_id=%v. Parent policy or other IDPS controls may apply.", [bypass_status(policy), override_status(policy), unknown_status(policy), object.get(policy, "base_policy_id", "not declared")]),
	}
}

review_needed(policy) {
	has_bypass(policy)
} {
	has_review_override(policy)
} {
	unknown_exceptions(policy)
}

bypass_status(policy) = "declared" {
	has_bypass(policy)
} else = "not detected" {
	true
}

override_status(policy) = "declared" {
	has_review_override(policy)
} else = "not detected" {
	true
}

unknown_status(policy) = "yes" {
	unknown_exceptions(policy)
} else = "no" {
	true
}

has_bypass(policy) {
	detection := object.get(policy, "intrusion_detection", {})
	is_object(detection)
	is_object(object.get(detection, "traffic_bypass", null))
} {
	detection := object.get(policy, "intrusion_detection", {})
	is_object(detection)
	bypasses := object.get(detection, "traffic_bypass", null)
	is_array(bypasses)
	count(bypasses) > 0
}

overrides(policy) = [entry] {
	detection := object.get(policy, "intrusion_detection", {})
	is_object(detection)
	entry := object.get(detection, "signature_overrides", null)
	is_object(entry)
} else = entries {
	detection := object.get(policy, "intrusion_detection", {})
	is_object(detection)
	entries := object.get(detection, "signature_overrides", null)
	is_array(entries)
} else = [] {
	true
}

has_review_override(policy) {
	entry := overrides(policy)[_]
	object.get(entry, "state", null) == "Off"
} {
	entry := overrides(policy)[_]
	object.get(entry, "state", null) == "Alert"
}

has_key(obj, key) {
	object.keys(obj)[_] == key
}

unknown_exceptions(policy) {
	dynamic := object.get(policy, "dynamic", {})
	common_lib.valid_key(dynamic, "intrusion_detection")
} {
	has_key(policy, "intrusion_detection")
	not is_object(policy.intrusion_detection)
} {
	detection := object.get(policy, "intrusion_detection", {})
	is_object(detection)
	dynamic := object.get(detection, "dynamic", {})
	common_lib.valid_key(dynamic, "traffic_bypass")
} {
	detection := object.get(policy, "intrusion_detection", {})
	is_object(detection)
	dynamic := object.get(detection, "dynamic", {})
	common_lib.valid_key(dynamic, "signature_overrides")
} {
	detection := object.get(policy, "intrusion_detection", {})
	is_object(detection)
	has_key(detection, "traffic_bypass")
	value := object.get(detection, "traffic_bypass", null)
	not is_object(value)
	not is_array(value)
} {
	detection := object.get(policy, "intrusion_detection", {})
	is_object(detection)
	has_key(detection, "signature_overrides")
	value := object.get(detection, "signature_overrides", null)
	not is_object(value)
	not is_array(value)
} {
	entry := overrides(policy)[_]
	not is_object(entry)
} {
	entry := overrides(policy)[_]
	is_object(entry)
	state := object.get(entry, "state", null)
	state != "Off"
	state != "Alert"
	state != "Deny"
} {
	detection := object.get(policy, "intrusion_detection", {})
	is_object(detection)
	bypasses := object.get(detection, "traffic_bypass", null)
	is_array(bypasses)
	entry := bypasses[_]
	not is_object(entry)
}
