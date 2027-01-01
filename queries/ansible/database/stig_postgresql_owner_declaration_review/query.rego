package Cx

import data.generic.common as common_lib
import data.generic.ansible as ansible_lib

postgresql_db_modules := {
	"community.postgresql.postgresql_db",
	"postgresql_db",
}

postgresql_schema_modules := {
	"community.postgresql.postgresql_schema",
	"postgresql_schema",
}

postgresql_owner_modules := {
	"community.postgresql.postgresql_owner",
	"postgresql_owner",
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := postgresql_db_modules[_]
	params := task[module]
	is_object(params)
	object.get(params, "state", "present") != "absent"
	observation := owner_observation(params, "owner")
	task_name := object.get(task, "name", "unnamed PostgreSQL database task")

	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": task_name,
		"searchKey": sprintf("%s[%s].owner", [module, task_name]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review the declared PostgreSQL database owner against the approved owner roster for V-206547; this INFO signal does not determine authorization",
		"keyActualValue": sprintf("PostgreSQL database task owner=%s. Task execution, approval, deployed ownership, or owners of every database object are not established.", [observation]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := postgresql_schema_modules[_]
	params := task[module]
	is_object(params)
	object.get(params, "state", "present") != "absent"
	observation := owner_observation(params, "owner")
	task_name := object.get(task, "name", "unnamed PostgreSQL schema task")

	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": task_name,
		"searchKey": sprintf("%s[%s].owner", [module, task_name]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review the declared PostgreSQL schema owner against the approved owner roster for V-206547; this INFO signal does not determine authorization",
		"keyActualValue": sprintf("PostgreSQL schema task owner=%s. Task execution, approval, deployed ownership, or owners of every database object are not established.", [observation]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := postgresql_owner_modules[_]
	params := task[module]
	is_object(params)
	owner := owner_observation(params, "new_owner")
	object_type := owner_observation(params, "obj_type")
	object_name := owner_observation(params, "obj_name")
	reassign := owner_observation(params, "reassign_owned_by")
	task_name := object.get(task, "name", "unnamed PostgreSQL owner task")

	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": task_name,
		"searchKey": sprintf("%s[%s].new_owner", [module, task_name]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review the declared PostgreSQL object-owner assignment against the approved owner roster for V-206547; this INFO signal does not determine authorization",
		"keyActualValue": sprintf("PostgreSQL owner task new_owner=%s obj_type=%s obj_name=%s reassign_owned_by=%s. Task execution, approval, and effective ownership are not established.", [owner, object_type, object_name, reassign]),
	}
}

owner_observation(resource, field) = value {
	owner := object.get(resource, field, null)
	is_string(owner)
	not is_template(owner)
	value := owner
} else = value {
	owner := object.get(resource, field, null)
	is_array(owner)
	not has_non_string_member(owner)
	not has_template_member(owner)
	value := sprintf("%v", [owner])
} else = "unknown (not declared; no Ansible value is inferred)" {
	not has_key(resource, field)
} else = "unknown (null or unsupported value)" {
	owner := object.get(resource, field, null)
	owner == null
} else = "unknown (expression or template)" {
	owner := object.get(resource, field, null)
	is_string(owner)
	is_template(owner)
} else = "unknown (list contains a non-string or expression value)" {
	owner := object.get(resource, field, null)
	is_array(owner)
	has_non_string_member(owner)
} else = "unknown (list contains a non-string or expression value)" {
	owner := object.get(resource, field, null)
	is_array(owner)
	has_template_member(owner)
} else = "unknown (unsupported owner value)" {
	owner := object.get(resource, field, null)
	not is_string(owner)
	not is_array(owner)
	owner != null
}

has_non_string_member(values) {
	value := values[_]
	not is_string(value)
}

has_template_member(values) {
	value := values[_]
	is_string(value)
	is_template(value)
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
