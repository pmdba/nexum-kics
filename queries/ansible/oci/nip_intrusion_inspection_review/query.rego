package Cx

import data.generic.ansible as ansible_lib
import data.generic.common as common_lib

modules := {"oracle.oci.oci_network_firewall_policy", "oci_network_firewall_policy"}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := modules[_]
	config := task[module]
	object.get(config, "state", "present") != "absent"
	rules := object.get(config, "security_rules", [])
	is_array(rules)
	rule := rules[index]
	action := action_status(rule)
	{"inspect", "unknown"}[action]
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.security_rules[%d]", [task_key(task, module), index]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module, "security_rules", index])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared intrusion inspection coverage",
		"keyActualValue": sprintf("OCI Network Firewall rule action=%s; inspection=%s; task state=%s. NIP V-251338 and V-251367 applicability, DPI capability, monitored traffic and effective deployment require review.", [action, inspection_status(rule, action), state_status(config)]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := modules[_]
	config := task[module]
	object.get(config, "state", "present") != "absent"
	object.keys(config)[_] == "security_rules"
	rules := config.security_rules
	not is_array(rules)
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.security_rules", [task_key(task, module)]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module, "security_rules"])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared intrusion inspection coverage",
		"keyActualValue": sprintf("OCI Network Firewall security rules are unresolved; task state=%s. NIP V-251338 and V-251367 applicability, DPI capability, monitored traffic and effective deployment require review.", [state_status(config)]),
	}
}

action_status(rule) = "inspect" {
	is_object(rule)
	upper(object.get(rule, "action", "")) == "INSPECT"
} else = "other" {
	is_object(rule)
	{"ALLOW", "DROP", "REJECT"}[upper(object.get(rule, "action", ""))]
} else = "unknown" {
	true
}

inspection_status(rule, action) = "unknown" {
	action == "unknown"
} else = mode {
	is_object(rule)
	value := upper(object.get(rule, "inspection", ""))
	{"INTRUSION_DETECTION", "INTRUSION_PREVENTION"}[value]
	mode := lower(value)
} else = "unknown" {
	true
}

state_status(config) = "present (default)" {
	not has_key(config, "state")
} else = state {
	state := object.get(config, "state", null)
	{"present", "absent"}[state]
} else = "unknown" {
	true
}

has_key(obj, key) {
	object.keys(obj)[_] == key
}

task_key(task, module) = key {
	name := object.get(task, "name", "")
	is_string(name)
	name != ""
	key := sprintf("name={{%s}}.{{%s}}", [name, module])
} else = key {
	key := sprintf("{{%s}}", [module])
}
