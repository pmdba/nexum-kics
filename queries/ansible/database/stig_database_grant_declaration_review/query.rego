package Cx

import data.generic.common as common_lib
import data.generic.ansible as ansible_lib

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

postgresql_membership_modules := {
	"community.postgresql.postgresql_membership",
	"postgresql_membership",
}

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
	role_flags_signal(params)
	observation := role_flags_observation(params)
	task_name := object.get(task, "name", "unnamed PostgreSQL user task")

	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": task_name,
		"searchKey": sprintf("%s[%s].role_attr_flags", [module, task_name]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review these declared PostgreSQL role attributes for V-206521; this INFO signal does not determine authorization or compliance",
		"keyActualValue": sprintf("PostgreSQL task role_attr_flags=%s. Task execution, approval, effective role attributes, and other database products are not established.", [observation]),
	}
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
	observation := privilege_observation(params, field)
	task_name := object.get(task, "name", "unnamed PostgreSQL privilege task")

	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": task_name,
		"searchKey": sprintf("%s[%s].%s", [module, task_name, field]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review this declared PostgreSQL privilege grant for V-206521 and the V-206548 DDL-role requirement; this INFO signal does not classify DDL rights or determine authorization",
		"keyActualValue": sprintf("PostgreSQL task %s=%s. Task execution, policy approval, effective or inherited access, and other database engines are not established.", [field, observation]),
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
	privileges := privilege_observation(params, "priv")
	members := privilege_observation(params, "members")
	task_name := object.get(task, "name", "unnamed MySQL role task")

	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": task_name,
		"searchKey": sprintf("%s[%s].priv", [module, task_name]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review this declared MySQL/MariaDB role privilege and membership assignment for V-206521 and the V-206548 DDL-role requirement; this INFO signal does not classify DDL rights or determine authorization",
		"keyActualValue": sprintf("MySQL/MariaDB role task priv=%s members=%s. Task execution, policy approval, effective or inherited access, and default-role activation are not established.", [privileges, members]),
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
	observation := privilege_observation(params, "priv")
	task_name := object.get(task, "name", "unnamed MySQL user task")

	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": task_name,
		"searchKey": sprintf("%s[%s].priv", [module, task_name]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review this declared MySQL/MariaDB user privilege grant for V-206521 and the V-206548 DDL-role requirement; this INFO signal does not classify DDL rights or determine authorization",
		"keyActualValue": sprintf("MySQL/MariaDB task priv=%s. Task execution, policy approval, effective or inherited access, and other database engines are not established.", [observation]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := postgresql_membership_modules[_]
	params := task[module]
	is_object(params)
	object.get(params, "state", "present") != "absent"
	group_field := membership_group_field(params)
	target_field := membership_target_field(params)
	groups := privilege_observation(params, group_field)
	targets := privilege_observation(params, target_field)
	task_name := object.get(task, "name", "unnamed PostgreSQL membership task")

	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": task_name,
		"searchKey": sprintf("%s[%s].%s", [module, task_name, target_field]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review this declared PostgreSQL role membership for V-206521 and the V-206548 DDL-role requirement; this INFO signal does not classify DDL rights or determine authorization",
		"keyActualValue": sprintf("PostgreSQL task membership groups=%s target_roles=%s. Task execution, policy approval, effective or inherited access, and other database engines are not established.", [groups, targets]),
	}
}

role_flags_signal(params) {
	value := object.get(params, "role_attr_flags", null)
	has_key(params, "role_attr_flags")
	value != ""
} else {
	has_dynamic(params, "role_attr_flags")
}

role_flags_observation(params) = value {
	value := object.get(params, "role_attr_flags", null)
	is_string(value)
	not is_template(value)
} else = "unknown (null or unsupported value)" {
	object.get(params, "role_attr_flags", null) == null
	has_key(params, "role_attr_flags")
} else = "unknown (expression or template)" {
	value := object.get(params, "role_attr_flags", null)
	is_string(value)
	is_template(value)
} else = "unknown (unsupported value)" {
	value := object.get(params, "role_attr_flags", null)
	not is_string(value)
	value != null
} else = "unknown (dynamic role_attr_flags; evaluated value unavailable)" {
	has_dynamic(params, "role_attr_flags")
}

membership_group_field(params) = "groups" {
	has_key(params, "groups")
} else = "group" {
	not has_key(params, "groups")
	has_key(params, "group")
} else = "source_roles" {
	not has_key(params, "groups")
	not has_key(params, "group")
	has_key(params, "source_roles")
} else = "source_role" {
	not has_key(params, "groups")
	not has_key(params, "group")
	not has_key(params, "source_roles")
	not has_key(params, "source_role")
} else = "groups" {
	not has_key(params, "groups")
	not has_key(params, "group")
	not has_key(params, "source_roles")
	not has_key(params, "source_role")
}

membership_target_field(params) = "target_roles" {
	has_key(params, "target_roles")
} else = "target_role" {
	not has_key(params, "target_roles")
	has_key(params, "target_role")
} else = "users" {
	not has_key(params, "target_roles")
	not has_key(params, "target_role")
	has_key(params, "users")
} else = "user" {
	not has_key(params, "target_roles")
	not has_key(params, "target_role")
	not has_key(params, "users")
	not has_key(params, "user")
} else = "target_roles" {
	not has_key(params, "target_roles")
	not has_key(params, "target_role")
	not has_key(params, "users")
	not has_key(params, "user")
}

postgresql_privilege_field(params) = "privs" {
	has_key(params, "privs")
} else = "priv" {
	not has_key(params, "privs")
}

privilege_observation(params, field) = value {
	grant := object.get(params, field, null)
	is_string(grant)
	not is_template(grant)
	value := grant
} else = value {
	grant := object.get(params, field, null)
	is_array(grant)
	not has_non_string_member(grant)
	not has_template_member(grant)
	value := sprintf("%v", [grant])
} else = value {
	grant := object.get(params, field, null)
	is_object(grant)
	not has_template_object_member(grant)
	not has_non_string_object_member(grant)
	value := "structured privilege dictionary declared (see source task)"
} else = "unknown (not declared; no Ansible value is inferred)" {
	not has_key(params, field)
} else = "unknown (null or unsupported value)" {
	grant := object.get(params, field, null)
	grant == null
} else = "unknown (expression or template)" {
	grant := object.get(params, field, null)
	is_string(grant)
	is_template(grant)
} else = "unknown (list contains a non-string or expression value)" {
	grant := object.get(params, field, null)
	is_array(grant)
	has_non_string_member(grant)
} else = "unknown (list contains a non-string or expression value)" {
	grant := object.get(params, field, null)
	is_array(grant)
	has_template_member(grant)
} else = "unknown (structured privilege contains an expression or unsupported value)" {
	grant := object.get(params, field, null)
	is_object(grant)
	has_template_object_member(grant)
} else = "unknown (structured privilege contains an expression or unsupported value)" {
	grant := object.get(params, field, null)
	is_object(grant)
	has_non_string_object_member(grant)
} else = "unknown (unsupported privilege value)" {
	grant := object.get(params, field, null)
	not is_string(grant)
	not is_array(grant)
	not is_object(grant)
	grant != null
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

has_dynamic(params, field) {
	dynamic := object.get(params, "dynamic", {})
	is_object(dynamic)
	is_object(object.get(dynamic, field, null))
}

is_template(value) {
	contains(value, "${")
} else {
	contains(value, "{{")
} else {
	contains(value, "{%")
}
