package Cx

import data.generic.common as common_lib

audit_flags := {"cloudsql.enable_pgaudit", "pgaudit.log"}

CxPolicy[result] {
	doc := input.document[i]
	resource := doc.resource.google_sql_database_instance[name]
	engine := object.get(resource, "database_version", null)
	is_string(engine)
	regex.match("^POSTGRES_[0-9]+(_[0-9]+)*$", engine)
	flag := audit_flags[_]
	value := flag_observation(resource, flag)

	result := {
		"documentId": doc.id,
		"resourceType": "google_sql_database_instance",
		"resourceName": name,
		"searchKey": sprintf("google_sql_database_instance[%s].settings.database_flags[%s]", [name, flag]),
		"searchLine": common_lib.build_search_line(["resource", "google_sql_database_instance", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review this Cloud SQL audit flag for V-206523, V-206527, V-206616, and V-206624; this INFO signal does not establish compliance",
		"keyActualValue": sprintf("Cloud SQL PostgreSQL %s=%s. Extension creation, deployment, startup activation, required audit events, and effective logging are not established.", [flag, value]),
	}
}

settings_object(resource) = null {
	has_dynamic(resource, "settings")
} else = settings {
	settings := object.get(resource, "settings", null)
	is_object(settings)
} else = settings[0] {
	settings := object.get(resource, "settings", null)
	is_array(settings)
	count(settings) == 1
	is_object(settings[0])
} else = null {
	true
}

flags_list(resource) = null {
	settings := settings_object(resource)
	not is_object(settings)
} else = null {
	settings := settings_object(resource)
	has_dynamic(settings, "database_flags")
} else = [flags] {
	settings := settings_object(resource)
	flags := object.get(settings, "database_flags", null)
	is_object(flags)
} else = flags {
	settings := settings_object(resource)
	flags := object.get(settings, "database_flags", null)
	is_array(flags)
} else = null {
	true
}

flag_observation(resource, flag) = "unknown (settings or database_flags not a declared list)" {
	flags := flags_list(resource)
	not is_array(flags)
} else = "unknown (flag names unresolved)" {
	flags := flags_list(resource)
	flag_names_unresolved(flags)
} else = "unknown (flag not declared)" {
	flags := flags_list(resource)
	matches := [item | item := flags[_]; is_object(item); object.get(item, "name", null) == flag]
	count(matches) == 0
} else = "unknown (duplicate flag declarations)" {
	flags := flags_list(resource)
	matches := [item | item := flags[_]; is_object(item); object.get(item, "name", null) == flag]
	count(matches) > 1
} else = result {
	flags := flags_list(resource)
	matches := [item | item := flags[_]; is_object(item); object.get(item, "name", null) == flag]
	count(matches) == 1
	result := flag_value(matches[0])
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
	is_template(name)
}

flag_value(flag) = "unknown (not declared)" {
	not has_key(flag, "value")
} else = "unknown (expression or template)" {
	value := flag.value
	is_string(value)
	is_template(value)
} else = value {
	value := flag.value
	is_string(value)
} else = "unknown (null or non-string)" {
	true
}

has_dynamic(obj, field) {
	dynamic := object.get(obj, "dynamic", null)
	is_object(dynamic)
	has_key(dynamic, field)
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
