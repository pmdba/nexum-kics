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
	rules := object.get(firewall, "allowed", null)
	is_array(rules)
	rule := rules[index]
	is_object(rule)
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.allowed[%d]", [search_key(task, module), index]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module, "allowed", index])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared allow rules against deny-by-default policy",
		"keyActualValue": sprintf("Declared Google Cloud firewall allow rule; direction=%s; disabled=%s; state=%s. NIP V-251368 applicability, complete policy and effective traffic require review.", [direction_status(firewall), disabled_status(firewall), state_status(firewall)]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := modules[_]
	firewall := task[module]
	state_status(firewall) != "absent"
	disabled_status(firewall) != "true"
	unresolved_allowed(firewall)
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.allowed", [search_key(task, module)]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared allow rules against deny-by-default policy",
		"keyActualValue": sprintf("Google Cloud firewall allowed rules are unresolved; direction=%s; disabled=%s; state=%s. NIP V-251368 applicability and effective policy require review.", [direction_status(firewall), disabled_status(firewall), state_status(firewall)]),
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

direction_status(firewall) = "INGRESS (documented module default)" {
	not has_key(firewall, "direction")
} else = direction {
	direction := object.get(firewall, "direction", null)
	{"INGRESS", "EGRESS"}[direction]
} else = "unknown" {
	true
}

disabled_status(firewall) = "false (documented module default)" {
	not has_key(firewall, "disabled")
} else = "true" {
	ansible_lib.isAnsibleTrue(firewall.disabled)
} else = "false" {
	ansible_lib.isAnsibleFalse(firewall.disabled)
} else = "unknown" {
	true
}

state_status(firewall) = "present (documented module default)" {
	not has_key(firewall, "state")
} else = state {
	state := object.get(firewall, "state", null)
	{"present", "absent"}[state]
} else = "unknown" {
	true
}

unresolved_allowed(firewall) {
	has_key(firewall, "allowed")
	not is_array(firewall.allowed)
} {
	is_array(firewall.allowed)
	item := firewall.allowed[_]
	not is_object(item)
}
