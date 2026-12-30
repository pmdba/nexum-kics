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
	object.get(config, "state", "present") != "absent"
	rules := object.get(config, "rules", null)
	is_array(rules)
	rule := rules[index]
	is_object(rule)
	access_status(rule) != "Deny"
	protocol_status(rule) != "specific"
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.rules[%d]", [search_key(task, module), index]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module, "rules", index])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review traffic scope and effective restrictions",
		"keyActualValue": sprintf("Direction=%s; access=%s; protocol=%s; task state=%v. Boundary applicability and traffic separation require review.", [direction_status(rule), access_status(rule), protocol_status(rule), object.get(config, "state", "present")]),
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
		"keyExpectedValue": "Review traffic scope and effective restrictions",
		"keyActualValue": sprintf("Rules=unknown; task state=%v. Boundary applicability and traffic separation require review.", [object.get(config, "state", "present")]),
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

unresolved_rules(config) {
	has_key(config, "rules")
	not is_array(config.rules)
} {
	rules := object.get(config, "rules", null)
	is_array(rules)
	item := rules[_]
	not is_object(item)
}

direction_status(rule) = "Inbound (default)" {
	not has_key(rule, "direction")
} else = direction {
	direction := object.get(rule, "direction", null)
	{"Inbound", "Outbound"}[direction]
} else = "unknown" {
	true
}

access_status(rule) = "Allow (default)" {
	not has_key(rule, "access")
} else = access {
	access := object.get(rule, "access", null)
	{"Allow", "Deny"}[access]
} else = "unknown" {
	true
}

protocol_status(rule) = "all (default)" {
	not has_key(rule, "protocol")
} else = "all" {
	object.get(rule, "protocol", null) == "*"
} else = "specific" {
	protocol := object.get(rule, "protocol", null)
	{"Tcp", "TCP", "Udp", "UDP", "Icmp", "ICMP"}[protocol]
} else = "unknown" {
	true
}
