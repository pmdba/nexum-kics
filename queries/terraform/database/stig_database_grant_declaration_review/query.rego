package Cx

import data.generic.common as common_lib

CxPolicy[result] {
	doc := input.document[i]
	resource := doc.resource.postgresql_grant[name]
	observation := grant_observation(resource, "privileges")

	result := {
		"documentId": doc.id,
		"resourceType": "postgresql_grant",
		"resourceName": name,
		"searchKey": sprintf("postgresql_grant[%s].privileges", [name]),
		"searchLine": common_lib.build_search_line(["resource", "postgresql_grant", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review this declared PostgreSQL privilege grant for V-206521 and the V-206548 DDL-role requirement; this INFO signal does not classify DDL rights or determine authorization",
		"keyActualValue": sprintf("PostgreSQL grant privileges=%s. IaC does not establish approval, effective or inherited access, runtime state, or other database engines.", [observation]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	resource := doc.resource.mysql_grant[name]
	not has_key(resource, "roles")
	observation := grant_observation(resource, "privileges")

	result := {
		"documentId": doc.id,
		"resourceType": "mysql_grant",
		"resourceName": name,
		"searchKey": sprintf("mysql_grant[%s].privileges", [name]),
		"searchLine": common_lib.build_search_line(["resource", "mysql_grant", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review this declared MySQL/MariaDB privilege grant for V-206521 and the V-206548 DDL-role requirement; this INFO signal does not classify DDL rights or determine authorization",
		"keyActualValue": sprintf("MySQL/MariaDB grant privileges=%s. IaC does not establish approval, effective or inherited access, runtime state, or other database engines.", [observation]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	resource := doc.resource.mysql_grant[name]
	has_key(resource, "roles")
	observation := grant_observation(resource, "roles")

	result := {
		"documentId": doc.id,
		"resourceType": "mysql_grant",
		"resourceName": name,
		"searchKey": sprintf("mysql_grant[%s].roles", [name]),
		"searchLine": common_lib.build_search_line(["resource", "mysql_grant", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review this declared MySQL role grant for V-206521 and the V-206548 DDL-role requirement; this INFO signal does not classify DDL rights or determine authorization",
		"keyActualValue": sprintf("MySQL role grant roles=%s. IaC does not establish approval, effective or inherited access, runtime state, or other database engines.", [observation]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	resource := doc.resource.postgresql_grant_role[name]
	role := grant_observation(resource, "role")
	granted_role := grant_observation(resource, "grant_role")
	admin_option := admin_option_observation(resource)

	result := {
		"documentId": doc.id,
		"resourceType": "postgresql_grant_role",
		"resourceName": name,
		"searchKey": sprintf("postgresql_grant_role[%s].grant_role", [name]),
		"searchLine": common_lib.build_search_line(["resource", "postgresql_grant_role", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review this declared PostgreSQL role membership for V-206521 and the V-206548 DDL-role requirement; this INFO signal does not classify DDL rights or determine authorization",
		"keyActualValue": sprintf("PostgreSQL role membership member=%s group=%s with_admin_option=%s. IaC does not establish approval, effective or inherited access, runtime state, or other database engines.", [role, granted_role, admin_option]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	resource := doc.resource.postgresql_role[name]
	has_key(resource, "roles")
	observation := grant_observation(resource, "roles")

	result := {
		"documentId": doc.id,
		"resourceType": "postgresql_role",
		"resourceName": name,
		"searchKey": sprintf("postgresql_role[%s].roles", [name]),
		"searchLine": common_lib.build_search_line(["resource", "postgresql_role", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review these declared PostgreSQL role memberships for V-206521 and the V-206548 DDL-role requirement; this INFO signal does not classify DDL rights or determine authorization",
		"keyActualValue": sprintf("PostgreSQL role memberships=%s. IaC does not establish approval, effective or inherited access, runtime state, or other database engines.", [observation]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	resource := doc.resource.postgresql_role[name]
	field := {"superuser", "create_database", "create_role"}[_]
	role_attribute_signal(resource, field)
	observation := role_attribute_observation(resource, field)

	result := {
		"documentId": doc.id,
		"resourceType": "postgresql_role",
		"resourceName": name,
		"searchKey": sprintf("postgresql_role[%s].%s", [name, field]),
		"searchLine": common_lib.build_search_line(["resource", "postgresql_role", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review this declared PostgreSQL role attribute for V-206521; this INFO signal does not determine authorization or compliance",
		"keyActualValue": sprintf("PostgreSQL role attribute %s=%s. The provider documents false as the omitted-field default; IaC does not establish approval, effective state, or other database products.", [field, observation]),
	}
}

role_attribute_signal(resource, field) {
	has_key(resource, field)
	object.get(resource, field, null) != false
} else {
	has_dynamic(resource, field)
}

role_attribute_observation(resource, field) = "true" {
	object.get(resource, field, null) == true
} else = "unknown (null or non-boolean)" {
	object.get(resource, field, null) == null
	has_key(resource, field)
} else = "unknown (expression or template)" {
	value := object.get(resource, field, null)
	is_string(value)
	is_template(value)
} else = "unknown (non-boolean literal)" {
	value := object.get(resource, field, null)
	value != null
	not is_boolean(value)
	not is_template(value)
} else = "unknown (dynamic attribute; evaluated value unavailable)" {
	has_dynamic(resource, field)
}

admin_option_observation(resource) = value {
	admin_option := object.get(resource, "with_admin_option", false)
	is_boolean(admin_option)
	value := sprintf("%v", [admin_option])
} else = "unknown (null or non-boolean)" {
	admin_option := object.get(resource, "with_admin_option", null)
	not is_boolean(admin_option)
	not is_string(admin_option)
	not has_dynamic(resource, "with_admin_option")
} else = "unknown (expression or template)" {
	admin_option := object.get(resource, "with_admin_option", null)
	is_string(admin_option)
	is_template(admin_option)
} else = "unknown (non-boolean literal)" {
	admin_option := object.get(resource, "with_admin_option", null)
	is_string(admin_option)
	not is_template(admin_option)
} else = "unknown (dynamic with_admin_option block; evaluated value unavailable)" {
	has_dynamic(resource, "with_admin_option")
}

grant_observation(resource, field) = value {
	grant := object.get(resource, field, null)
	is_array(grant)
	not has_non_string_member(grant)
	not has_template_member(grant)
	value := sprintf("%v", [grant])
} else = value {
	grant := object.get(resource, field, null)
	is_string(grant)
	not is_template(grant)
	value := grant
} else = "unknown (not declared; defaults and effective grants are not inferred)" {
	not has_key(resource, field)
	not has_dynamic(resource, field)
} else = "unknown (null or unsupported value)" {
	grant := object.get(resource, field, null)
	grant == null
	not has_dynamic(resource, field)
} else = "unknown (expression or template)" {
	grant := object.get(resource, field, null)
	is_string(grant)
	is_template(grant)
} else = "unknown (list contains a non-string or expression value)" {
	grant := object.get(resource, field, null)
	is_array(grant)
	has_non_string_member(grant)
} else = "unknown (list contains a non-string or expression value)" {
	grant := object.get(resource, field, null)
	is_array(grant)
	has_template_member(grant)
} else = "unknown (structured or unsupported privilege value)" {
	grant := object.get(resource, field, null)
	not is_array(grant)
	not is_string(grant)
	grant != null
	not has_dynamic(resource, field)
} else = "unknown (dynamic privileges block; evaluated value unavailable)" {
	has_dynamic(resource, field)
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
