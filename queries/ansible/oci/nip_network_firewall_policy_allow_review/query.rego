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
	is_object(rule)
	action := action_status(rule)
	action == "allow"
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.security_rules[%d]", [task_key(task, module), index]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module, "security_rules", index])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review OCI Network Firewall Policy ALLOW rules against deny-by-default policy",
		"keyActualValue": sprintf("OCI Network Firewall Policy action=%s; task state=%s. NIP V-251368 applicability, complete policy and effective traffic require review.", [action, state_status(config)]),
	}
}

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
	is_object(rule)
	action_status(rule) == "unknown"
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.security_rules[%d]", [task_key(task, module), index]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module, "security_rules", index])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review OCI Network Firewall Policy ALLOW rules against deny-by-default policy",
		"keyActualValue": sprintf("OCI Network Firewall Policy rule action is unresolved; task state=%s. NIP V-251368 applicability and effective policy require review.", [state_status(config)]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := modules[_]
	config := task[module]
	object.get(config, "state", "present") != "absent"
	rules := object.get(config, "security_rules", null)
	not is_array(rules)
	has_key(config, "security_rules")
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.security_rules", [task_key(task, module)]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module, "security_rules"])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review OCI Network Firewall Policy ALLOW rules against deny-by-default policy",
		"keyActualValue": sprintf("OCI Network Firewall Policy security rules are unresolved; task state=%s. NIP V-251368 applicability and effective policy require review.", [state_status(config)]),
	}
}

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
	not is_object(rule)
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.security_rules[%d]", [task_key(task, module), index]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module, "security_rules", index])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review OCI Network Firewall Policy ALLOW rules against deny-by-default policy",
		"keyActualValue": sprintf("OCI Network Firewall Policy rule is unresolved; task state=%s. NIP V-251368 applicability and effective policy require review.", [state_status(config)]),
	}
}

task_key(task, module) = key {
	name := object.get(task, "name", "")
	is_string(name)
	name != ""
	key := sprintf("name={{%s}}.{{%s}}", [name, module])
} else = key {
	key := sprintf("{{%s}}", [module])
}

action_status(rule) = "unknown" {
	not is_string(object.get(rule, "action", null))
} else = "unknown" {
	contains(rule.action, "{{")
} else = "unknown" {
	contains(rule.action, "{%")
} else = action {
	action := lower(rule.action)
	action == "allow"
} else = "drop" {
	lower(object.get(rule, "action", "")) == "drop"
} else = "reject" {
	lower(object.get(rule, "action", "")) == "reject"
} else = "inspect" {
	lower(object.get(rule, "action", "")) == "inspect"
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
