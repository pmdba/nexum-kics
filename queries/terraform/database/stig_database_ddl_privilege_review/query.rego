package Cx

import data.generic.common as common_lib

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

CxPolicy[result] {
	doc := input.document[i]
	resource := doc.resource.postgresql_grant[name]
	observation := postgresql_ddl_observation(resource, "privileges")
	observation != "no identified DDL-capable privilege in the static declaration"

	result := {
		"documentId": doc.id,
		"resourceType": "postgresql_grant",
		"resourceName": name,
		"searchKey": sprintf("postgresql_grant[%s].privileges", [name]),
		"searchLine": common_lib.build_search_line(["resource", "postgresql_grant", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review this declared PostgreSQL privilege for potential V-206548 DDL or logic-change access; object-scope semantics and authorized membership are not determined",
		"keyActualValue": sprintf("PostgreSQL grant %s. IaC does not establish approval, effective or inherited access, runtime state, or all DDL-capable privileges.", [observation]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	resource := doc.resource.postgresql_schema[name]
	blocks := schema_policy_blocks(resource)
	policy := blocks[_]
	field := {"create", "create_with_grant"}[_]
	object.get(policy, field, null) == true

	result := {
		"documentId": doc.id,
		"resourceType": "postgresql_schema",
		"resourceName": name,
		"searchKey": sprintf("postgresql_schema[%s].policy.%s", [name, field]),
		"searchLine": common_lib.build_search_line(["resource", "postgresql_schema", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review this declared PostgreSQL schema CREATE permission for potential V-206548 logic-module creation; this INFO signal does not identify approved users",
		"keyActualValue": sprintf("PostgreSQL schema policy declares %s=true. The recipient, effective scope, approval, and deployed privileges are not established.", [field]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	resource := doc.resource.postgresql_schema[name]
	blocks := schema_policy_blocks(resource)
	policy := blocks[_]
	field := {"create", "create_with_grant"}[_]
	value := object.get(policy, field, null)
	has_key(policy, field)
	value != true
	value != false

	result := {
		"documentId": doc.id,
		"resourceType": "postgresql_schema",
		"resourceName": name,
		"searchKey": sprintf("postgresql_schema[%s].policy.%s", [name, field]),
		"searchLine": common_lib.build_search_line(["resource", "postgresql_schema", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review this unknown PostgreSQL schema CREATE permission for potential V-206548 logic-module creation; this INFO signal does not identify approved users",
		"keyActualValue": sprintf("PostgreSQL schema policy %s=unknown (null, expression, or unsupported value). The recipient, effective scope, approval, and deployed privileges are not established.", [field]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	resource := doc.resource.postgresql_schema[name]
	has_dynamic(resource, "policy")

	result := {
		"documentId": doc.id,
		"resourceType": "postgresql_schema",
		"resourceName": name,
		"searchKey": sprintf("postgresql_schema[%s].policy", [name]),
		"searchLine": common_lib.build_search_line(["resource", "postgresql_schema", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review this dynamic PostgreSQL schema policy for potential V-206548 logic-module creation; this INFO signal does not identify approved users",
		"keyActualValue": "PostgreSQL schema policy is unknown (dynamic policy block; evaluated permissions are unavailable). The recipient, effective scope, approval, and deployed privileges are not established.",
	}
}

schema_policy_blocks(resource) = normalized {
	raw := object.get(resource, "policy", null)
	is_array(raw)
	normalized := raw
} else = normalized {
	raw := object.get(resource, "policy", null)
	is_object(raw)
	normalized := [raw]
}

CxPolicy[result] {
	doc := input.document[i]
	resource := doc.resource.mysql_grant[name]
	not has_key(resource, "roles")
	observation := mysql_ddl_observation(resource, "privileges")
	observation != "no identified DDL-capable privilege in the static declaration"

	result := {
		"documentId": doc.id,
		"resourceType": "mysql_grant",
		"resourceName": name,
		"searchKey": sprintf("mysql_grant[%s].privileges", [name]),
		"searchLine": common_lib.build_search_line(["resource", "mysql_grant", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review this declared MySQL/MariaDB privilege for potential V-206548 DDL or logic-change access; object-scope semantics and authorized membership are not determined",
		"keyActualValue": sprintf("MySQL/MariaDB grant %s. IaC does not establish approval, effective or inherited access, runtime state, or all DDL-capable privileges.", [observation]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	resource := doc.resource.mysql_grant[name]
	has_key(resource, "roles")
	observation := mysql_role_ddl_observation(resource)
	value := sprintf("%v", [observation])

	result := {
		"documentId": doc.id,
		"resourceType": "mysql_grant",
		"resourceName": name,
		"searchKey": sprintf("mysql_grant[%s].roles", [name]),
		"searchLine": common_lib.build_search_line(["resource", "mysql_grant", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review this MySQL role assignment for potential inherited V-206548 DDL or logic-change access; the assigned roles' privileges are not determined",
		"keyActualValue": sprintf("MySQL role assignment %s. IaC does not establish effective membership or approval.", [value]),
	}
}

postgresql_ddl_observation(resource, field) = value {
	grant := object.get(resource, field, null)
	is_array(grant)
	not has_non_string_member(grant)
	not has_template_member(grant)
	has_privilege_token(grant, postgresql_ddl_privileges)
	value := sprintf("declared privileges=%v include a DDL-capable or broad privilege token", [grant])
} else = "unknown (not declared)" {
	not has_key(resource, field)
} else = "unknown (null or unsupported value)" {
	grant := object.get(resource, field, null)
	grant == null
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
} else = "no identified DDL-capable privilege in the static declaration" {
	grant := object.get(resource, field, null)
	is_array(grant)
	not has_non_string_member(grant)
	not has_template_member(grant)
	not has_privilege_token(grant, postgresql_ddl_privileges)
} else = "unknown (unsupported privilege shape)" {
	grant := object.get(resource, field, null)
	not is_array(grant)
	not is_string(grant)
	grant != null
}

mysql_ddl_observation(resource, field) = value {
	grant := object.get(resource, field, null)
	is_array(grant)
	not has_non_string_member(grant)
	not has_template_member(grant)
	has_privilege_token(grant, mysql_ddl_privileges)
	value := sprintf("declared privileges=%v include a DDL-capable or broad privilege token", [grant])
} else = value {
	grant := object.get(resource, field, null)
	is_string(grant)
	not is_template(grant)
	has_privilege_string_token(grant, mysql_ddl_privileges)
	value := sprintf("declared privileges=%s include a DDL-capable or broad privilege token", [grant])
} else = "unknown (not declared; a role-based grant or provider default is not evaluated)" {
	not has_key(resource, field)
} else = "unknown (null or unsupported value)" {
	grant := object.get(resource, field, null)
	grant == null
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
} else = "unknown (list contains a non-string or expression value)" {
	grant := object.get(resource, field, null)
	is_array(grant)
	has_template_member(grant)
} else = "no identified DDL-capable privilege in the static declaration" {
	grant := object.get(resource, field, null)
	is_array(grant)
	not has_non_string_member(grant)
	not has_template_member(grant)
	not has_privilege_token(grant, mysql_ddl_privileges)
} else = "no identified DDL-capable privilege in the static declaration" {
	grant := object.get(resource, field, null)
	is_string(grant)
	not is_template(grant)
	not has_privilege_string_token(grant, mysql_ddl_privileges)
} else = "unknown (unsupported privilege shape)" {
	grant := object.get(resource, field, null)
	not is_array(grant)
	not is_string(grant)
	grant != null
}

mysql_role_ddl_observation(resource) = value {
	roles := object.get(resource, "roles", null)
	is_array(roles)
	not has_non_string_member(roles)
	not has_template_member(roles)
	value := sprintf("roles=%v; DDL capabilities of those roles are unknown", [roles])
} else = "unknown (null or unsupported role-list value)" {
	roles := object.get(resource, "roles", null)
	roles == null
} else = "unknown (expression or template)" {
	roles := object.get(resource, "roles", null)
	is_string(roles)
	is_template(roles)
} else = "unknown (role list contains a non-string or expression value)" {
	roles := object.get(resource, "roles", null)
	is_array(roles)
	has_non_string_member(roles)
} else = "unknown (role list contains a non-string or expression value)" {
	roles := object.get(resource, "roles", null)
	is_array(roles)
	has_template_member(roles)
} else = "unknown (unsupported role-list value)" {
	roles := object.get(resource, "roles", null)
	not is_array(roles)
	not is_string(roles)
	roles != null
}

has_privilege_token(values, tokens) {
	value := values[_]
	is_string(value)
	lower(value) == tokens[_]
}

has_privilege_string_token(value, tokens) {
	token := tokens[_]
	pattern := sprintf("(?i)(^|[,/:])\\s*%s\\s*(,|/|$)", [token])
	regex.match(pattern, value)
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

has_dynamic(resource, field) {
	dynamic := object.get(resource, "dynamic", {})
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
