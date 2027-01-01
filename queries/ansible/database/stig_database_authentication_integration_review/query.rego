package Cx

import data.generic.common as common_lib
import data.generic.ansible as ansible_lib

auth_modules := {
	"amazon.aws.rds_instance": "enable_iam_database_authentication",
	"rds_instance": "enable_iam_database_authentication",
	"amazon.aws.rds_cluster": "enable_iam_database_authentication",
	"rds_cluster": "enable_iam_database_authentication",
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := object.keys(auth_modules)[_]
	params := task[module]
	is_object(params)
	field := auth_modules[module]
	observation := authentication_observation(params, field)
	task_name := object.get(task, "name", "unnamed AWS RDS authentication task")
	not task_is_absent(params)

	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": task_name,
		"searchKey": sprintf("%s[%s].%s", [module, task_name, field]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review this declared AWS RDS IAM database-authentication option for V-206520; this INFO signal does not establish organization-wide authentication or compliance",
		"keyActualValue": sprintf("AWS RDS task enable_iam_database_authentication=%s. Task execution, authentication for every principal, approved account management, or disabling DBMS-managed/password authentication are not established.", [observation]),
	}
}

authentication_observation(params, field) = value {
	raw := object.get(params, field, null)
	is_boolean(raw)
	value := sprintf("%v", [raw])
} else = "unknown (not declared; Ansible documents IAM authentication disabled by default on creation; existing state is not inferred)" {
	not has_key(params, field)
} else = "unknown (null or non-boolean)" {
	raw := object.get(params, field, null)
	raw == null
	has_key(params, field)
} else = "unknown (expression or template)" {
	raw := object.get(params, field, null)
	is_string(raw)
	is_template(raw)
} else = "unknown (non-boolean literal)" {
	raw := object.get(params, field, null)
	is_string(raw)
	not is_template(raw)
}

task_is_absent(params) {
	object.get(params, "state", "") == "absent"
}

has_key(obj, key) {
	is_object(obj)
	object.keys(obj)[_] == key
}

is_template(value) {
	contains(value, "{{")
} else {
	contains(value, "{%")
}
