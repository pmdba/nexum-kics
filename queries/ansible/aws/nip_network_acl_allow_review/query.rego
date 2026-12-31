package Cx

import data.generic.ansible as ansible_lib
import data.generic.common as common_lib

modules := {"amazon.aws.ec2_vpc_nacl", "ec2_vpc_nacl"}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := modules[_]
	config := task[module]
	object.get(config, "state", "present") != "absent"
	direction := directions[_]
	rules := object.get(config, direction, [])
	is_array(rules)
	rule := rules[index]
	is_object(rule)
	action := action_status(rule_values(rule))
	action != "deny"
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.%s[%d]", [task_key(task, module), direction, index]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module, direction, index])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared allow rules against deny-by-default policy",
		"keyActualValue": sprintf("AWS network ACL task action=%s; direction=%s; protocol=%s; state=%s. NIP V-251368 applicability, complete policy and effective traffic require review.", [action, direction, protocol_status(rule_values(rule)), state_status(config)]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := modules[_]
	config := task[module]
	object.get(config, "state", "present") != "absent"
	direction := directions[_]
	has_key(config, direction)
	rules := config[direction]
	not is_array(rules)
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.%s", [task_key(task, module), direction]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module, direction])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared allow rules against deny-by-default policy",
		"keyActualValue": sprintf("AWS network ACL %s rules are unresolved; state=%s. NIP V-251368 applicability and effective policy require review.", [direction, state_status(config)]),
	}
}

directions := {"ingress", "egress"}

task_key(task, module) = key {
	name := object.get(task, "name", "")
	is_string(name)
	name != ""
	key := sprintf("name={{%s}}.{{%s}}", [name, module])
} else = key {
	key := sprintf("{{%s}}", [module])
}

rule_values(rule) = values {
	is_object(rule)
	values := object.get(rule, "playbooks", [])
} else = rule {
	is_array(rule)
}

action_status(values) = "unknown" {
	count(values) < 3
} else = "unknown" {
	not is_string(values[2])
} else = "unknown" {
	contains(values[2], "{{")
} else = "unknown" {
	contains(values[2], "{%")
} else = action {
	action := lower(values[2])
	action == "allow"
} else = "deny" {
	lower(values[2]) == "deny"
} else = "unknown" {
	true
}

protocol_status(values) = "unknown" {
	count(values) < 2
} else = "unknown" {
	not is_string(values[1])
} else = "unknown" {
	contains(values[1], "{{")
} else = "unknown" {
	contains(values[1], "{%")
} else = protocol {
	protocol := values[1]
}

state_status(config) = state {
	state := object.get(config, "state", "present (default)")
	is_string(state)
	not contains(state, "{{")
	not contains(state, "{%")
} else = "unknown" {
	true
}

has_key(obj, key) {
	is_object(obj)
	object.keys(obj)[_] == key
}
