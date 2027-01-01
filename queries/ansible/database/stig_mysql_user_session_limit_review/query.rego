package Cx

import data.generic.common as common_lib
import data.generic.ansible as ansible_lib

mysql_user_modules := {"ansible.mysql.mysql_user", "mysql_user"}
mysql_variables_modules := {"ansible.mysql.mysql_variables", "mysql_variables"}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := mysql_user_modules[_]
	params := task[module]
	is_object(params)
	object.get(params, "state", "present") != "absent"
	limit := limit_observation(params)
	state := state_observation(params)
	task_name := object.get(task, "name", "unnamed MySQL user task")

	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": task_name,
		"searchKey": sprintf("%s[%s].resource_limits.MAX_USER_CONNECTIONS", [module, task_name]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review the declared MySQL or MariaDB account connection limit for V-206519; this INFO signal does not assess an organization-defined threshold",
		"keyActualValue": sprintf("MySQL or MariaDB user task state=%s; MAX_USER_CONNECTIONS=%s. Task execution, global fallback, engine version, effective account limits, and the organization-defined threshold are not established.", [state, limit]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := mysql_variables_modules[_]
	params := task[module]
	is_object(params)
	object.get(params, "variable", null) == "max_user_connections"
	value := global_value_observation(params)
	mode := global_mode_observation(params)
	task_name := object.get(task, "name", "unnamed MySQL variables task")

	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": task_name,
		"searchKey": sprintf("%s[%s].value", [module, task_name]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review the declared MySQL global connection limit for V-206519; this INFO signal does not assess an organization-defined threshold",
		"keyActualValue": sprintf("MySQL max_user_connections task value=%s; mode=%s. Task execution, server identity, effective account limits, and the organization-defined threshold are not established.", [value, mode]),
	}
}

global_value_observation(params) = "not declared (read-only task)" {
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
	raw := params.value
	is_string(raw)
	value := sprintf("%s", [raw])
} else = value {
	raw := params.value
	is_number(raw)
	value := sprintf("%v", [raw])
} else = "unknown (null or non-scalar)" {
	true
}

global_mode_observation(params) = value {
	value := object.get(params, "mode", "global")
	value == {"global", "persist", "persist_only"}[_]
} else = "unknown" {
	true
}

state_observation(params) = "present" {
	object.get(params, "state", "present") == "present"
} else = "unknown" {
	true
}

limit_observation(params) = "unknown (resource_limits not declared)" {
	not has_key(params, "resource_limits")
} else = "unknown (resource_limits null, template, or non-object)" {
	not is_object(object.get(params, "resource_limits", null))
} else = "unknown (MAX_USER_CONNECTIONS not declared)" {
	limits := params.resource_limits
	not has_key(limits, "MAX_USER_CONNECTIONS")
} else = value {
	limit := params.resource_limits.MAX_USER_CONNECTIONS
	is_number(limit)
	value := sprintf("%v", [limit])
} else = "unknown (null, template, or non-numeric)" {
	true
}

has_key(obj, key) {
	is_object(obj)
	object.keys(obj)[_] == key
}
