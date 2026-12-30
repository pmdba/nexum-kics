package Cx

import data.generic.ansible as ansible_lib
import data.generic.common as common_lib

modules := {"google.cloud.gcp_compute_firewall", "gcp_compute_firewall"}

CxPolicy[result] {
	doc := input.document[i]
	id := doc.id
	task := ansible_lib.tasks[id][_]
	walk(doc.playbooks, [path, task])
	module := modules[_]
	rule := task[module]
	object.get(rule, "state", "present") != "absent"
	not ansible_lib.isAnsibleTrue(object.get(rule, "disabled", false))
	status := logging_status(rule)
	result := {
		"documentId": id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": search_key(task, module),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review whether this firewall rule is covered by monitoring",
		"keyActualValue": sprintf("%s; direction=%v; state=%v; disabled=%v. Other monitoring may exist.", [status, object.get(rule, "direction", "INGRESS"), object.get(rule, "state", "present"), object.get(rule, "disabled", false)]),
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

logging_status(rule) = "Logging is explicitly disabled" {
	config := object.get(rule, "log_config", {})
	is_object(config)
	ansible_lib.isAnsibleFalse(object.get(config, "enable", "missing"))
} else = "Logging is not declared; effective state is unknown" {
	config := object.get(rule, "log_config", {})
	is_object(config)
	object.get(config, "enable", "missing") == "missing"
} else = "Logging configuration is unresolved" {
	config := object.get(rule, "log_config", {})
	not is_object(config)
} else = "Logging configuration is unresolved" {
	config := object.get(rule, "log_config", {})
	is_object(config)
	value := object.get(config, "enable", "missing")
	not ansible_lib.isAnsibleTrue(value)
	not ansible_lib.isAnsibleFalse(value)
	value != "missing"
}
