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
	object.get(config, "action", null) != "remove"
	rules := object.get(config, "security_rules", null)
	is_array(rules)
	rule := rules[index]
	is_object(rule)
	protocol := protocol_status(rule)
	protocol != "specific"
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.security_rules[%d]", [search_key(task, module), index]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module, "security_rules", index])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review traffic scope and effective restrictions",
		"keyActualValue": sprintf("Direction=%s; protocol=%s; action=%s. Boundary applicability and traffic separation require review.", [direction_status(rule), protocol, action_status(config)]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := modules[_]
	config := task[module]
	object.get(config, "action", null) != "remove"
	unresolved_rules(config)
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.security_rules", [search_key(task, module)]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review traffic scope and effective restrictions",
		"keyActualValue": sprintf("Rules=unknown; action=%s. Boundary applicability and traffic separation require review.", [action_status(config)]),
	}
}

unresolved_rules(config) {
	not is_array(object.get(config, "security_rules", null))
} {
	rules := object.get(config, "security_rules", null)
	is_array(rules)
	item := rules[_]
	not is_object(item)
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
	{"add", "update"}[action]
} else = "unknown" {
	true
}

direction_status(rule) = direction {
	direction := object.get(rule, "direction", null)
	{"INGRESS", "EGRESS"}[direction]
} else = "unknown" {
	true
}

protocol_status(rule) = "all" {
	object.get(rule, "protocol", null) == "all"
} else = "specific" {
	value := object.get(rule, "protocol", null)
	is_string(value)
	regex.match("^[0-9]+$", value)
	number := to_number(value)
	number >= 0
	number <= 255
} else = "unknown" {
	true
}
