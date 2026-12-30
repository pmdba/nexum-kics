package Cx

import data.generic.common as common_lib

CxPolicy[result] {
	doc := input.document[i]
	firewall := doc.resource.google_compute_firewall[name]
	disabled_status(firewall) != "true"
	item := allow_items(firewall)[index]
	is_object(item)
	result := {
		"documentId": doc.id,
		"resourceType": "google_compute_firewall",
		"resourceName": name,
		"searchKey": sprintf("google_compute_firewall[%s].allow[%d]", [name, index]),
		"searchLine": common_lib.build_search_line(["resource", "google_compute_firewall", name, "allow", index], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared allow rules against deny-by-default policy",
		"keyActualValue": sprintf("Declared Google Cloud firewall allow rule; direction=%s; disabled=%s. NIP V-251368 applicability, complete policy and effective traffic require review.", [direction_status(firewall), disabled_status(firewall)]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	firewall := doc.resource.google_compute_firewall[name]
	disabled_status(firewall) != "true"
	unresolved_allow(firewall)
	result := {
		"documentId": doc.id,
		"resourceType": "google_compute_firewall",
		"resourceName": name,
		"searchKey": sprintf("google_compute_firewall[%s].allow", [name]),
		"searchLine": common_lib.build_search_line(["resource", "google_compute_firewall", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared allow rules against deny-by-default policy",
		"keyActualValue": sprintf("Google Cloud firewall allow configuration is unresolved; direction=%s; disabled=%s. NIP V-251368 applicability and effective policy require review.", [direction_status(firewall), disabled_status(firewall)]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	firewall := doc.resource.google_compute_firewall[name]
	disabled_status(firewall) != "true"
	not has_key(firewall, "allow")
	not has_key(firewall, "deny")
	not has_dynamic_allow(firewall)
	result := {
		"documentId": doc.id,
		"resourceType": "google_compute_firewall",
		"resourceName": name,
		"searchKey": sprintf("google_compute_firewall[%s]", [name]),
		"searchLine": common_lib.build_search_line(["resource", "google_compute_firewall", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared allow rules against deny-by-default policy",
		"keyActualValue": "Google Cloud firewall defines neither allow nor deny rules; effective rule set is unknown. NIP V-251368 applicability requires review.",
	}
}

allow_items(firewall) = items {
	is_object(firewall.allow)
	items := [firewall.allow]
} else = items {
	is_array(firewall.allow)
	items := firewall.allow
} else = [] {
	true
}

unresolved_allow(firewall) {
	dynamic := object.get(firewall, "dynamic", {})
	common_lib.valid_key(dynamic, "allow")
} {
	has_key(firewall, "allow")
	value := firewall.allow
	not is_object(value)
	not is_array(value)
} {
	is_array(firewall.allow)
	item := firewall.allow[_]
	not is_object(item)
}

has_dynamic_allow(firewall) {
	dynamic := object.get(firewall, "dynamic", {})
	common_lib.valid_key(dynamic, "allow")
}

direction_status(firewall) = "INGRESS (documented provider default)" {
	not has_key(firewall, "direction")
} else = direction {
	direction := object.get(firewall, "direction", null)
	{"INGRESS", "EGRESS"}[direction]
} else = "unknown" {
	true
}

disabled_status(firewall) = "false (documented provider default)" {
	not has_key(firewall, "disabled")
} else = "true" {
	firewall.disabled == true
} else = "false" {
	firewall.disabled == false
} else = "unknown" {
	true
}

has_key(obj, key) {
	is_object(obj)
	object.keys(obj)[_] == key
}
