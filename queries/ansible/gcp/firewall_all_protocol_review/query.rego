package Cx

import data.generic.ansible as ansible_lib
import data.generic.common as common_lib

modules := {"google.cloud.gcp_compute_firewall", "gcp_compute_firewall"}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := modules[_]
	firewall := task[module]
	state_status(firewall) != "absent"
	disabled_status(firewall) != "true"
	status := allow_status(firewall)
	status != "specific or absent"
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": search_key(task, module),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review traffic scope and effective restrictions",
		"keyActualValue": sprintf("Direction=%s; allowed=%s; disabled=%s; state=%s. Boundary applicability and traffic separation require review.", [direction_status(firewall), status, disabled_status(firewall), state_status(firewall)]),
	}
}

search_key(task, module) = key {
	name := object.get(task, "name", "")
	is_string(name)
	name != ""
	key := sprintf("name={{%s}}.{{%s}}", [name, module])
} else = key {
	key := sprintf("{{%s}}", [module])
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
} else = "true" {
	ansible_lib.isAnsibleTrue(firewall.disabled)
} else = "false" {
	ansible_lib.isAnsibleFalse(firewall.disabled)
} else = "unknown" {
	true
}

state_status(firewall) = "present (default)" {
	not has_key(firewall, "state")
} else = state {
	state := object.get(firewall, "state", null)
	{"present", "absent"}[state]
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

has_all(firewall) {
	is_array(firewall.allowed)
	item := firewall.allowed[_]
	is_object(item)
	protocol_status(item) == "all"
}

has_unknown(firewall) {
	has_key(firewall, "allowed")
	not is_array(firewall.allowed)
} {
	is_array(firewall.allowed)
	item := firewall.allowed[_]
	not is_object(item)
} {
	is_array(firewall.allowed)
	item := firewall.allowed[_]
	is_object(item)
	protocol_status(item) == "unknown"
}

protocol_status(item) = "all" {
	object.get(item, "ip_protocol", null) == "all"
} else = "specific" {
	value := object.get(item, "ip_protocol", null)
	{"tcp", "udp", "icmp", "esp", "ah", "sctp", "ipip"}[value]
} else = "specific" {
	value := object.get(item, "ip_protocol", null)
	is_string(value)
	regex.match("^[0-9]+$", value)
	number := to_number(value)
	number >= 0
	number <= 255
} else = "unknown" {
	true
}
