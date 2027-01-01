package Cx

import data.generic.common as common_lib
import data.generic.ansible as ansible_lib

modules := {"community.postgresql.postgresql_alter_system", "postgresql_alter_system"}
parameter_names := {"pgaudit.log", "\"pgaudit.log\""}
cloud_sql_modules := {"google.cloud.gcp_sql_instance", "gcp_sql_instance"}
cloud_sql_audit_flags := {"cloudsql.enable_pgaudit", "pgaudit.log"}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := modules[_]
	params := task[module]
	is_object(params)
	parameter_names[object.get(params, "param", null)]
	value := value_observation(params)
	task_name := object.get(task, "name", "unnamed PostgreSQL configuration task")

	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": task_name,
		"searchKey": sprintf("%s[%s].value", [module, task_name]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review this pgAudit session logging declaration for V-206523, V-206527, V-206616, and V-206624; this INFO signal does not establish compliance",
		"keyActualValue": sprintf("PostgreSQL pgaudit.log task value=%s. Extension availability, task execution, startup activation, required audit events, and effective logging are not established.", [value]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := cloud_sql_modules[_]
	params := task[module]
	is_object(params)
	engine := object.get(params, "database_version", null)
	is_string(engine)
	regex.match("^POSTGRES_[0-9]+(_[0-9]+)*$", engine)
	object.get(params, "state", "present") != "absent"
	state := cloud_sql_state(params)
	flag := cloud_sql_audit_flags[_]
	value := flag_observation(params, flag)
	task_name := object.get(task, "name", "unnamed Cloud SQL task")

	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": task_name,
		"searchKey": sprintf("%s[%s].settings.database_flags[%s]", [module, task_name, flag]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review this Cloud SQL audit flag for V-206523, V-206527, V-206616, and V-206624; this INFO signal does not establish compliance",
		"keyActualValue": sprintf("Cloud SQL PostgreSQL task state=%s; %s=%s. Extension creation, task execution, startup activation, required audit events, and effective logging are not established.", [state, flag, value]),
	}
}

cloud_sql_state(params) = "present" {
	object.get(params, "state", "present") == "present"
} else = "unknown" {
	true
}

flag_observation(params, flag) = "unknown (settings or database_flags not a declared list)" {
	settings := object.get(params, "settings", null)
	not is_object(settings)
} else = "unknown (settings or database_flags not a declared list)" {
	settings := params.settings
	not is_array(object.get(settings, "database_flags", null))
} else = "unknown (flag names unresolved)" {
	flags := params.settings.database_flags
	flag_names_unresolved(flags)
} else = "unknown (flag not declared or names unresolved)" {
	flags := params.settings.database_flags
	matches := [item | item := flags[_]; is_object(item); object.get(item, "name", null) == flag]
	count(matches) == 0
} else = "unknown (duplicate flag declarations)" {
	flags := params.settings.database_flags
	matches := [item | item := flags[_]; is_object(item); object.get(item, "name", null) == flag]
	count(matches) > 1
} else = result {
	flags := params.settings.database_flags
	matches := [item | item := flags[_]; is_object(item); object.get(item, "name", null) == flag]
	count(matches) == 1
	result := cloud_flag_value(matches[0])
}

flag_names_unresolved(flags) {
	item := flags[_]
	not is_object(item)
} else {
	item := flags[_]
	is_object(item)
	name := object.get(item, "name", null)
	not is_string(name)
} else {
	item := flags[_]
	is_object(item)
	name := object.get(item, "name", null)
	is_string(name)
	contains(name, "{{")
} else {
	item := flags[_]
	is_object(item)
	name := object.get(item, "name", null)
	is_string(name)
	contains(name, "{%")
}

cloud_flag_value(flag) = "unknown (not declared)" {
	not has_key(flag, "value")
} else = "unknown (template)" {
	value := flag.value
	is_string(value)
	contains(value, "{{")
} else = "unknown (template)" {
	value := flag.value
	is_string(value)
	contains(value, "{%")
} else = value {
	value := flag.value
	is_string(value)
} else = "unknown (null or non-string)" {
	true
}

value_observation(params) = "unknown (not declared)" {
	not has_key(params, "value")
} else = "reset (effective value unknown)" {
	params.value == "_RESET"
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
} else = "unknown (null or non-string)" {
	true
}

has_key(obj, key) {
	is_object(obj)
	object.keys(obj)[_] == key
}
