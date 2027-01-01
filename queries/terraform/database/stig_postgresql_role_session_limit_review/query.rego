package Cx

import data.generic.common as common_lib

CxPolicy[result] {
	doc := input.document[i]
	resource := doc.resource.postgresql_role[name]
	role_login_is_true(resource)
	limit := connection_limit_observation(resource)

	result := {
		"documentId": doc.id,
		"resourceType": "postgresql_role",
		"resourceName": name,
		"searchKey": sprintf("postgresql_role[%s].connection_limit", [name]),
		"searchLine": common_lib.build_search_line(["resource", "postgresql_role", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review the declared PostgreSQL per-role connection limit for V-206519; this INFO signal does not assess an organization-defined threshold",
		"keyActualValue": sprintf("PostgreSQL login role connection_limit=%s. The organization-defined limit, effective role state, and other database engines are not established.", [limit]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	resource := doc.resource.postgresql_role[name]
	role_login_is_unknown(resource)
	limit := connection_limit_observation(resource)

	result := {
		"documentId": doc.id,
		"resourceType": "postgresql_role",
		"resourceName": name,
		"searchKey": sprintf("postgresql_role[%s].login", [name]),
		"searchLine": common_lib.build_search_line(["resource", "postgresql_role", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review whether this PostgreSQL role is a login account for V-206519; this INFO signal does not assess an organization-defined threshold",
		"keyActualValue": sprintf("login status is unknown; connection_limit=%s. The organization-defined limit and effective role state are not established.", [limit]),
	}
}

role_login_is_true(resource) {
	object.get(resource, "login", false) == true
}

role_login_is_unknown(resource) {
	has_key(resource, "login")
	login := object.get(resource, "login", null)
	not is_boolean(login)
}

connection_limit_observation(resource) = value {
	limit := object.get(resource, "connection_limit", null)
	is_number(limit)
	value := sprintf("%v", [limit])
} else = "unknown (not declared; provider documentation default is -1, meaning no limit)" {
	not has_key(resource, "connection_limit")
	not has_dynamic(resource, "connection_limit")
} else = "unknown (null or non-numeric)" {
	limit := object.get(resource, "connection_limit", null)
	not is_number(limit)
	not is_string(limit)
	not has_dynamic(resource, "connection_limit")
} else = "unknown (expression or template)" {
	limit := object.get(resource, "connection_limit", null)
	is_string(limit)
	is_template(limit)
} else = "unknown (non-numeric literal)" {
	limit := object.get(resource, "connection_limit", null)
	is_string(limit)
	not is_template(limit)
} else = "unknown (dynamic connection_limit block; evaluated value unavailable)" {
	has_dynamic(resource, "connection_limit")
}

has_dynamic(resource, field) {
	dynamic := object.get(resource, "dynamic", {})
	is_object(dynamic)
	is_object(object.get(dynamic, field, null))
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
