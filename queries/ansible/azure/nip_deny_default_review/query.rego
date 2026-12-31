package Cx

import data.generic.ansible as ansible_lib
import data.generic.common as common_lib

modules := {"azure.azcollection.azure_rm_securitygroup", "azure_rm_securitygroup"}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := modules[_]
	config := task[module]
	state_status(config) != "absent"
	key := {"rules", "default_rules"}[_]
	rules := object.get(config, key, null)
	is_array(rules)
	rule := rules[index]
	is_object(rule)
	access := access_status(rule)
	access != "Deny"
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.%s[%d]", [search_key(task, module), key, index]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module, key, index])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared allow rules against deny-by-default policy",
		"keyActualValue": sprintf("Azure security-group %s access=%s; direction=%s; task state=%s. NIP V-251368 applicability and effective policy require review.", [key, access, direction_status(rule, key), state_status(config)]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := modules[_]
	config := task[module]
	state_status(config) != "absent"
	key := {"rules", "default_rules"}[_]
	unresolved_list(config, key)
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.%s", [search_key(task, module), key]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module, key])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared allow rules against deny-by-default policy",
		"keyActualValue": sprintf("Azure security-group %s rules are unresolved; task state=%s. NIP V-251368 applicability and effective policy require review.", [key, state_status(config)]),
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

state_status(config) = "present (default)" {
	not has_key(config, "state")
} else = state {
	state := object.get(config, "state", null)
	{"present", "absent"}[state]
} else = "unknown" {
	true
}

access_status(rule) = "Allow (documented module default)" {
	not has_key(rule, "access")
} else = "Allow" {
	object.get(rule, "access", null) == "Allow"
} else = "Deny" {
	object.get(rule, "access", null) == "Deny"
} else = "unknown" {
	true
}

direction_status(rule, key) = "Inbound (documented module default)" {
	key == "rules"
	not has_key(rule, "direction")
} else = "Inbound (documented module default)" {
	key == "default_rules"
	not has_key(rule, "direction")
} else = direction {
	direction := object.get(rule, "direction", null)
	{"Inbound", "Outbound"}[direction]
} else = "unknown" {
	true
}

unresolved_list(config, key) {
	has_key(config, key)
	not is_array(config[key])
} {
	is_array(config[key])
	item := config[key][_]
	not is_object(item)
}
