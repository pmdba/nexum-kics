package Cx

import data.generic.common as common_lib
import data.generic.ansible as ansible_lib

postgresql_ddl_privileges := {"create", "trigger", "all", "all privileges"}
mysql_ddl_privileges := {
	"alter",
	"alter routine",
	"create",
	"create routine",
	"create tablespace",
	"create temporary tables",
	"create view",
	"drop",
	"event",
	"index",
	"references",
	"trigger",
	"all",
	"all privileges",
}

postgresql_privs_modules := {
	"community.postgresql.postgresql_privs",
	"postgresql_privs",
}

mysql_user_modules := {
	"ansible.mysql.mysql_user",
	"mysql_user",
}

mysql_role_modules := {
	"ansible.mysql.mysql_role",
	"mysql_role",
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := postgresql_privs_modules[_]
	params := task[module]
	is_object(params)
	object.get(params, "state", "present") != "absent"
	field := postgresql_privilege_field(params)
	observation := postgresql_ddl_observation(params, field)
	observation != "no identified DDL-capable privilege in the static declaration"
	task_name := object.get(task, "name", "unnamed PostgreSQL privilege task")

	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": task_name,
		"searchKey": sprintf("%s[%s].%s", [module, task_name, field]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review this declared PostgreSQL privilege for potential V-206548 DDL or logic-change access; object-scope semantics and authorized membership are not determined",
		"keyActualValue": sprintf("PostgreSQL task %s=%s. Task execution, approval, effective or inherited access, and all DDL-capable privileges are not established.", [field, observation]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := mysql_user_modules[_]
	params := task[module]
	is_object(params)
	object.get(params, "state", "present") != "absent"
	observation := mysql_ddl_observation(params, "priv")
	observation != "no identified DDL-capable privilege in the static declaration"
	task_name := object.get(task, "name", "unnamed MySQL user task")

	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": task_name,
		"searchKey": sprintf("%s[%s].priv", [module, task_name]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review this declared MySQL privilege for potential V-206548 DDL or logic-change access; object-scope semantics and authorized membership are not determined",
		"keyActualValue": sprintf("MySQL user task %s. Task execution, approval, effective or inherited access, and all DDL-capable privileges are not established.", [observation]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := mysql_role_modules[_]
	params := task[module]
	is_object(params)
	object.get(params, "state", "present") != "absent"
	observation := mysql_ddl_observation(params, "priv")
	observation != "no identified DDL-capable privilege in the static declaration"
	task_name := object.get(task, "name", "unnamed MySQL role task")

	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": task_name,
		"searchKey": sprintf("%s[%s].priv", [module, task_name]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review this declared MySQL role privilege for potential V-206548 DDL or logic-change access; member activation and authorized membership are not determined",
		"keyActualValue": sprintf("MySQL role task %s. Task execution, approval, effective or inherited access, default-role activation, and all DDL-capable privileges are not established.", [observation]),
	}
}

postgresql_privilege_field(params) = "privs" {
	has_key(params, "privs")
} else = "priv" {
	not has_key(params, "privs")
}

postgresql_ddl_observation(params, field) = value {
	grant := object.get(params, field, null)
	is_string(grant)
	not is_template(grant)
	has_privilege_string_token(grant, postgresql_ddl_privileges)
	value := sprintf("declared privileges=%s include a DDL-capable or broad privilege token", [grant])
} else = "unknown (not declared)" {
	not has_key(params, field)
} else = "unknown (null or unsupported value)" {
	grant := object.get(params, field, null)
	grant == null
} else = "unknown (expression or template)" {
	grant := object.get(params, field, null)
	is_string(grant)
	is_template(grant)
} else = "no identified DDL-capable privilege in the static declaration" {
	grant := object.get(params, field, null)
	is_string(grant)
	not is_template(grant)
	not has_privilege_string_token(grant, postgresql_ddl_privileges)
} else = "unknown (unsupported privilege shape)" {
	grant := object.get(params, field, null)
	not is_string(grant)
	not is_object(grant)
	grant != null
}

mysql_ddl_observation(params, field) = value {
	grant := object.get(params, field, null)
	is_string(grant)
	not is_template(grant)
	has_privilege_string_token(grant, mysql_ddl_privileges)
	value := sprintf("declared privileges=%s include a DDL-capable or broad privilege token", [grant])
} else = value {
	grant := object.get(params, field, null)
	is_object(grant)
	not has_template_object_member(grant)
	not has_non_string_object_member(grant)
	not has_template_object_member(grant)
	not has_non_string_object_member(grant)
	has_ddl_object_member(grant, mysql_ddl_privileges)
	value := "structured privilege mapping contains a DDL-capable or broad privilege token"
} else = "unknown (not declared; membership or other privilege source is not inferred)" {
	not has_key(params, field)
} else = "unknown (null or unsupported value)" {
	grant := object.get(params, field, null)
	grant == null
} else = "unknown (expression or template)" {
	grant := object.get(params, field, null)
	is_string(grant)
	is_template(grant)
} else = "no identified DDL-capable privilege in the static declaration" {
	grant := object.get(params, field, null)
	is_string(grant)
	not is_template(grant)
	not has_privilege_string_token(grant, mysql_ddl_privileges)
} else = "no identified DDL-capable privilege in the static declaration" {
	grant := object.get(params, field, null)
	is_object(grant)
	not has_template_object_member(grant)
	not has_non_string_object_member(grant)
	not has_ddl_object_member(grant, mysql_ddl_privileges)
} else = "unknown (structured privilege contains an expression or unsupported value)" {
	grant := object.get(params, field, null)
	is_object(grant)
	has_template_object_member(grant)
} else = "unknown (structured privilege contains an expression or unsupported value)" {
	grant := object.get(params, field, null)
	is_object(grant)
	has_non_string_object_member(grant)
} else = "unknown (unsupported privilege shape)" {
	grant := object.get(params, field, null)
	not is_string(grant)
	not is_object(grant)
	grant != null
}

has_ddl_object_member(obj, tokens) {
	key := object.keys(obj)[_]
	value := obj[key]
	is_string(value)
	has_privilege_string_token(value, tokens)
}

has_privilege_string_token(value, tokens) {
	token := tokens[_]
	pattern := sprintf("(?i)(^|[,/:])\\s*%s\\s*(,|/|$)", [token])
	regex.match(pattern, value)
}

has_template_object_member(obj) {
	key := object.keys(obj)[_]
	value := obj[key]
	is_string(value)
	is_template(value)
}

has_non_string_object_member(obj) {
	key := object.keys(obj)[_]
	value := obj[key]
	not is_string(value)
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
