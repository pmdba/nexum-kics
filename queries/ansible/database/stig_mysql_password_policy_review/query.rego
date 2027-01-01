package Cx

import data.generic.common as common_lib
import data.generic.ansible as ansible_lib

modules := {"ansible.mysql.mysql_variables", "mysql_variables"}
variables := {"default_password_lifetime", "password_history"}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := modules[_]
	params := task[module]
	is_object(params)
	variable := params.variable
	variables[variable]
	value := value_observation(params)
	mode := mode_observation(params)
	task_name := object.get(task, "name", "unnamed MySQL variables task")

	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": task_name,
		"searchKey": sprintf("%s[%s].value", [module, task_name]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review this password policy declaration for V-206555; this INFO signal does not establish compliance",
		"keyActualValue": sprintf("MySQL variable=%s; value=%s; mode=%s. Engine version, task execution, account overrides, password applicability, and effective policy are not established.", [variable, value, mode]),
	}
}

value_observation(params) = "not declared (read-only task)" {
	not has_key(params, "value")
} else = "unknown (template)" {
	value := params.value
	is_string(value)
	contains(value, "{{")
} else = "unknown (template)" {
	value := params.value
	is_string(value)
	contains(value, "{%")
} else = value {
	value := params.value
	is_string(value)
} else = value {
	raw := params.value
	is_number(raw)
	value := sprintf("%v", [raw])
} else = "unknown (null or non-scalar)" {
	true
}

mode_observation(params) = value {
	value := object.get(params, "mode", "global")
	value == {"global", "persist", "persist_only"}[_]
} else = "unknown" {
	true
}

has_key(obj, key) {
	is_object(obj)
	object.keys(obj)[_] == key
}
