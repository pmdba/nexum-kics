package Cx

import data.generic.ansible as ansible_lib
import data.generic.common as common_lib

modules := {"oracle.oci.oci_network_security_list", "oci_network_security_list"}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := modules[_]
	config := task[module]
	object.get(config, "state", "present") != "absent"
	rule_group := rule_groups[_]
	rules := object.get(config, rule_group, [])
	is_array(rules)
	rule := rules[index]
	is_object(rule)
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.%s[%d]", [task_key(task, module), rule_group, index]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module, rule_group, index])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared allow rules against deny-by-default policy",
		"keyActualValue": sprintf("OCI security-list %s rule declares an allow entry; protocol=%s; state=%s. NIP V-251368 applicability, complete policy and effective traffic require review.", [direction_status(rule_group), protocol_status(rule), state_status(config)]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := modules[_]
	config := task[module]
	object.get(config, "state", "present") != "absent"
	rule_group := rule_groups[_]
	has_key(config, rule_group)
	rules := config[rule_group]
	not is_array(rules)
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.%s", [task_key(task, module), rule_group]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module, rule_group])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared allow rules against deny-by-default policy",
		"keyActualValue": sprintf("OCI security-list %s rules are unresolved; state=%s. NIP V-251368 applicability and effective policy require review.", [direction_status(rule_group), state_status(config)]),
	}
}

rule_groups := {"ingress_security_rules", "egress_security_rules"}

task_key(task, module) = key {
	name := object.get(task, "name", "")
	is_string(name)
	name != ""
	key := sprintf("name={{%s}}.{{%s}}", [name, module])
} else = key {
	key := sprintf("{{%s}}", [module])
}

direction_status(rule_group) = "ingress" {
	rule_group == "ingress_security_rules"
} else = "egress" {
	rule_group == "egress_security_rules"
}

protocol_status(rule) = protocol {
	protocol := object.get(rule, "protocol", null)
	is_string(protocol)
	not contains(protocol, "{{")
	not contains(protocol, "{%")
} else = "unknown" {
	true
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
