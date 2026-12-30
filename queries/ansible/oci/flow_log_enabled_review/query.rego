package Cx

import data.generic.ansible as ansible_lib
import data.generic.common as common_lib

modules := {"oracle.oci.oci_logging_log", "oci_logging_log"}

CxPolicy[result] {
	doc := input.document[i]
	id := doc.id
	task := ansible_lib.tasks[id][_]
	walk(doc.playbooks, [path, task])
	module := modules[_]
	log := task[module]
	log.configuration.source.service == "flowlogs"
	object.get(log, "state", "present") != "absent"
	status := review_status(log)
	source := log.configuration.source
	result := {
		"documentId": id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": search_key(task, module),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review whether this flow log is covered by monitoring",
		"keyActualValue": sprintf("%s; state=%v; category=%v; resource=%v. Other monitoring may exist.", [status, object.get(log, "state", "present"), object.get(source, "category", "not declared"), object.get(source, "resource", "not declared")]),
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

review_status(log) = "Flow log is explicitly disabled" {
	ansible_lib.isAnsibleFalse(object.get(log, "is_enabled", null))
} else = "Flow log enabled state is not declared; effective state is unknown" {
	not has_enabled(log)
} else = "Flow log enabled state is unresolved" {
	value := object.get(log, "is_enabled", null)
	not ansible_lib.isAnsibleTrue(value)
	not ansible_lib.isAnsibleFalse(value)
} else = "Task state is unresolved" {
	object.get(log, "state", "present") != "present"
}

has_enabled(log) {
	object.keys(log)[_] == "is_enabled"
}
