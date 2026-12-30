package Cx

import data.generic.common as common_lib

CxPolicy[result] {
	doc := input.document[i]
	firewall := doc.resource.google_compute_firewall[name]
	disabled_status(firewall) != "true"
	status := allow_status(firewall)
	status != "specific or absent"
	result := {
		"documentId": doc.id,
		"resourceType": "google_compute_firewall",
		"resourceName": name,
		"searchKey": sprintf("google_compute_firewall[%s]", [name]),
		"searchLine": common_lib.build_search_line(["resource", "google_compute_firewall", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review traffic scope and effective restrictions",
		"keyActualValue": sprintf("Direction=%s; allow=%s; disabled=%s. Boundary applicability and traffic separation require review.", [direction_status(firewall), status, disabled_status(firewall)]),
	}
}

has_key(obj, key) {
	is_object(obj)
	object.keys(obj)[_] == key
}

direction_status(firewall) = "INGRESS (default)" {
	not has_key(firewall, "direction")
} else = direction {
	direction := object.get(firewall, "direction", null)
	{"INGRESS", "EGRESS"}[direction]
} else = "unknown" {
	true
}

disabled_status(firewall) = "false (default)" {
	not has_key(firewall, "disabled")
} else = "false" {
	firewall.disabled == false
} else = "true" {
	firewall.disabled == true
} else = "unknown" {
	true
}

allow_status(firewall) = "all and unknown" {
	has_all(firewall)
	has_unknown(firewall)
} else = "all" {
	has_all(firewall)
} else = "unknown" {
	has_unknown(firewall)
} else = "specific or absent" {
	true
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

has_all(firewall) {
	item := allow_items(firewall)[_]
	is_object(item)
	protocol_status(item) == "all"
}

has_unknown(firewall) {
	dynamic := object.get(firewall, "dynamic", {})
	has_key(dynamic, "allow")
} {
	has_key(firewall, "allow")
	value := firewall.allow
	not is_object(value)
	not is_array(value)
} {
	is_array(firewall.allow)
	item := firewall.allow[_]
	not is_object(item)
} {
	item := allow_items(firewall)[_]
	is_object(item)
	protocol_status(item) == "unknown"
}

protocol_status(item) = "all" {
	object.get(item, "protocol", null) == "all"
} else = "specific" {
	value := object.get(item, "protocol", null)
	{"tcp", "udp", "icmp", "esp", "ah", "sctp", "ipip"}[value]
} else = "specific" {
	value := object.get(item, "protocol", null)
	is_string(value)
	regex.match("^[0-9]+$", value)
	number := to_number(value)
	number >= 0
	number <= 255
} else = "unknown" {
	true
}
