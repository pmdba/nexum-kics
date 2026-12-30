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
	object.get(config, "state", "present") != "absent"
	rules := object.get(config, "rules", null)
	is_array(rules)
	rule := rules[index]
	is_object(rule)
	protocol := protocol_status(rule)
	protocol != "other"
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.rules[%d]", [search_key(task, module), index]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module, "rules", index])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review traffic roles and management/data separation",
		"keyActualValue": sprintf("Ingress protocol=%s; task state=%v. Traffic roles and effective separation require review.", [protocol, object.get(config, "state", "present")]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := modules[_]
	config := task[module]
	object.get(config, "state", "present") != "absent"
	unresolved_rules(config)
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.rules", [search_key(task, module)]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review traffic roles and management/data separation",
		"keyActualValue": sprintf("Ingress rules=unknown; task state=%v. Traffic roles and effective separation require review.", [object.get(config, "state", "present")]),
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

unresolved_rules(config) {
	object.keys(config)[_] == "rules"
	not is_array(config.rules)
} {
	rules := object.get(config, "rules", null)
	is_array(rules)
	item := rules[_]
	not is_object(item)
}

valid_protocol_number(value) {
	is_string(value)
	regex.match("^[0-9]+$", value)
	number := to_number(value)
	number >= 0
	number <= 255
} {
	is_number(value)
	value >= 0
	value <= 255
	floor(value) == value
}

has_proto(rule) {
	object.keys(rule)[_] == "proto"
}

protocol_status(rule) = "other" {
	not has_proto(rule)
} else = "all" {
	value := object.get(rule, "proto", null)
	{"all", "-1", -1}[value]
} else = "other" {
	value := object.get(rule, "proto", null)
	{"tcp", "udp", "icmp", "icmpv6"}[value]
} else = "other" {
	valid_protocol_number(object.get(rule, "proto", null))
} else = "unknown" {
	true
}
