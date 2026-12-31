package Cx

import data.generic.ansible as ansible_lib
import data.generic.common as common_lib

modules := {"amazon.aws.ec2_security_group", "ec2_security_group"}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := modules[_]
	config := task[module]
	state_status(config) != "absent"
	key := {"rules", "rules_egress", "egress_rules"}[_]
	not conflicted_egress(config, key)
	rules := object.get(config, key, null)
	is_array(rules)
	rule := rules[index]
	is_object(rule)
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.%s[%d]", [search_key(task, module), key, index]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module, key, index])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared allow rules against deny-by-default policy",
		"keyActualValue": sprintf("Declared AWS security-group allow rule; direction=%s; protocol=%s; task state=%s. NIP V-251368 applicability, complete policy and effective traffic require review.", [direction(key), protocol_status(rule), state_status(config)]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := modules[_]
	config := task[module]
	state_status(config) != "absent"
	key := {"rules", "rules_egress", "egress_rules"}[_]
	not conflicted_egress(config, key)
	unresolved_list(config, key)
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.%s", [search_key(task, module), key]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module, key])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared allow rules against deny-by-default policy",
		"keyActualValue": sprintf("AWS security-group %s rules are unresolved; task state=%s. NIP V-251368 applicability and effective policy require review.", [direction(key), state_status(config)]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := modules[_]
	config := task[module]
	state_status(config) != "absent"
	not has_key(config, "rules_egress")
	not has_key(config, "egress_rules")
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": search_key(task, module),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared allow rules against deny-by-default policy",
		"keyActualValue": sprintf("Outbound rules are omitted; amazon.aws %s documents a default all-out rule. NIP V-251368 applicability and effective policy require review.", [module]),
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

direction("rules") = "inbound"

direction("rules_egress") = "outbound"

direction("egress_rules") = "outbound"

state_status(config) = "present (default)" {
	not has_key(config, "state")
} else = state {
	state := object.get(config, "state", null)
	{"present", "absent"}[state]
} else = "unknown" {
	true
}

protocol_status(rule) = protocol {
	protocol := object.get(rule, "proto", null)
	is_string(protocol)
	not contains(protocol, "{{")
	not contains(protocol, "{%")
} else = "tcp (documented module default)" {
	not has_key(rule, "proto")
} else = "unknown" {
	true
}

has_key(obj, key) {
	is_object(obj)
	object.keys(obj)[_] == key
}

unresolved_list(config, key) {
	has_key(config, key)
	not is_array(config[key])
} {
	is_array(object.get(config, key, []))
	item := config[key][_]
	not is_object(item)
}

conflicted_egress(config, key) {
	key == "rules_egress"
	has_key(config, "egress_rules")
} {
	key == "egress_rules"
	has_key(config, "rules_egress")
}
