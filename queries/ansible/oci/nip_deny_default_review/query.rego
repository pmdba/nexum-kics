package Cx

import data.generic.ansible as ansible_lib
import data.generic.common as common_lib

modules := {"oracle.oci.oci_network_security_group_security_rule_actions", "oci_network_security_group_security_rule_actions"}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := modules[_]
	config := task[module]
	action_status(config) != "remove"
	rules := object.get(config, "security_rules", null)
	is_array(rules)
	rule := rules[index]
	is_object(rule)
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.security_rules[%d]", [search_key(task, module), index]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module, "security_rules", index])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared allow rules against deny-by-default policy",
		"keyActualValue": sprintf("Declared OCI NSG allow rule; direction=%s; protocol=%s; action=%s. NIP V-251368 applicability, complete policy and effective traffic require review.", [direction_status(rule), protocol_status(rule), action_status(config)]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := modules[_]
	config := task[module]
	action_status(config) != "remove"
	unresolved_rules(config)
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.security_rules", [search_key(task, module)]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared allow rules against deny-by-default policy",
		"keyActualValue": sprintf("OCI NSG security-rule configuration is unresolved; action=%s. NIP V-251368 applicability and effective policy require review.", [action_status(config)]),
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

action_status(config) = action {
	action := object.get(config, "action", null)
	{"add", "update", "remove"}[action]
} else = "unknown" {
	true
}

direction_status(rule) = direction {
	direction := object.get(rule, "direction", null)
	{"INGRESS", "EGRESS"}[direction]
} else = "unknown" {
	true
}

protocol_status(rule) = protocol {
	protocol := object.get(rule, "protocol", null)
	is_string(protocol)
	not contains(protocol, "{{")
	not contains(protocol, "{%")
} else = "unknown" {
	true
}

has_key(obj, key) {
	is_object(obj)
	object.keys(obj)[_] == key
}

unresolved_rules(config) {
	has_key(config, "security_rules")
	not is_array(config.security_rules)
} {
	is_array(config.security_rules)
	item := config.security_rules[_]
	not is_object(item)
}
