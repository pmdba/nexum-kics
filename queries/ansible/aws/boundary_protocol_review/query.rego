package Cx

import data.generic.ansible as ansible_lib
import data.generic.common as common_lib

modules := {"amazon.aws.ec2_security_group", "ec2_security_group"}
directions := {"rules": "inbound", "rules_egress": "outbound", "egress_rules": "outbound"}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := modules[_]
	config := task[module]
	object.get(config, "state", "present") != "absent"
	key := object.keys(directions)[_]
	not conflicted_egress(config, key)
	rules := object.get(config, key, null)
	is_array(rules)
	rule := rules[index]
	is_object(rule)
	protocol := protocol_status(rule)
	protocol != "other"
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.%s[%d]", [search_key(task, module), key, index]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module, key, index])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review boundary traffic applicability and restrictions",
		"keyActualValue": sprintf("Direction=%s; protocol=%s; task state=%v. BCAP/ICAP applicability and effective security stack require review.", [directions[key], protocol, object.get(config, "state", "present")]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := modules[_]
	config := task[module]
	object.get(config, "state", "present") != "absent"
	key := {"rules", "rules_egress"}[_]
	status := rules_status(config, key)
	status != "statically declared"
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.%s", [search_key(task, module), key]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review boundary traffic applicability and restrictions",
		"keyActualValue": sprintf("Direction=%s; rules=%s; task state=%v. BCAP/ICAP applicability and effective security stack require review.", [directions[key], status, object.get(config, "state", "present")]),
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

conflicted_egress(config, key) {
	key != "rules"
	has_key(config, "rules_egress")
	has_key(config, "egress_rules")
}

unresolved_list(value) {
	not is_array(value)
} {
	is_array(value)
	item := value[_]
	not is_object(item)
}

rules_status(config, key) = "unknown" {
	key == "rules_egress"
	conflicted_egress(config, key)
} else = "not declared" {
	key == "rules_egress"
	not has_key(config, "rules_egress")
	not has_key(config, "egress_rules")
} else = "unknown" {
	key == "rules_egress"
	has_key(config, "egress_rules")
	unresolved_list(config.egress_rules)
} else = "not declared" {
	key == "rules"
	not has_key(config, key)
} else = "unknown" {
	has_key(config, key)
	unresolved_list(config[key])
} else = "statically declared" {
	true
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
