package Cx

import data.generic.common as common_lib
import data.generic.ansible as ansible_lib

postgresql_user_modules := {
	"community.postgresql.postgresql_user",
	"postgresql_user",
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := postgresql_user_modules[_]
	params := task[module]
	is_object(params)
	object.get(params, "state", "present") != "absent"
	limit := connection_limit_observation(params)
	task_name := object.get(task, "name", "unnamed PostgreSQL user task")

	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": task_name,
		"searchKey": sprintf("%s[%s].conn_limit", [module, task_name]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review the declared PostgreSQL user connection limit for V-206519; this INFO signal does not assess an organization-defined threshold",
		"keyActualValue": sprintf("PostgreSQL user task conn_limit=%s. Task execution, the organization-defined limit, effective role state, and other database engines are not established.", [limit]),
	}
}

connection_limit_observation(resource) = value {
	limit := object.get(resource, "conn_limit", null)
	is_number(limit)
	value := sprintf("%v", [limit])
} else = "unknown (not declared; no Ansible value inferred)" {
	not has_key(resource, "conn_limit")
} else = "unknown (null or non-numeric)" {
	limit := object.get(resource, "conn_limit", null)
	not is_number(limit)
	not is_string(limit)
} else = "unknown (expression or template)" {
	limit := object.get(resource, "conn_limit", null)
	is_string(limit)
	is_template(limit)
}

has_key(obj, key) {
	is_object(obj)
	object.keys(obj)[_] == key
}

is_template(value) {
	contains(value, "${")
} else {
	contains(value, "{{")
} else {
	contains(value, "{%")
}
