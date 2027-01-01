package Cx

import data.generic.common as common_lib

auth_resources := {"aws_db_instance", "aws_rds_cluster"}

CxPolicy[result] {
	doc := input.document[i]
	resource_type := auth_resources[_]
	resource := doc.resource[resource_type][name]
	observation := authentication_observation(resource)

	result := {
		"documentId": doc.id,
		"resourceType": resource_type,
		"resourceName": name,
		"searchKey": sprintf("%s[%s].iam_database_authentication_enabled", [resource_type, name]),
		"searchLine": common_lib.build_search_line(["resource", resource_type, name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review this declared AWS RDS IAM database-authentication option for V-206520; this INFO signal does not establish organization-wide authentication or compliance",
		"keyActualValue": sprintf("AWS RDS iam_database_authentication_enabled=%s. This option does not establish authentication for every principal, approved account management, or that DBMS-managed/password authentication is disabled.", [observation]),
	}
}

authentication_observation(resource) = value {
	raw := object.get(resource, "iam_database_authentication_enabled", null)
	is_boolean(raw)
	value := sprintf("%v", [raw])
} else = "unknown (not declared; AWS documents IAM authentication disabled by default on creation; existing state is not inferred)" {
	not has_key(resource, "iam_database_authentication_enabled")
	not has_dynamic(resource, "iam_database_authentication_enabled")
} else = "unknown (null or non-boolean)" {
	raw := object.get(resource, "iam_database_authentication_enabled", null)
	raw == null
	has_key(resource, "iam_database_authentication_enabled")
	not has_dynamic(resource, "iam_database_authentication_enabled")
} else = "unknown (expression or template)" {
	raw := object.get(resource, "iam_database_authentication_enabled", null)
	is_string(raw)
	is_template(raw)
} else = "unknown (non-boolean literal)" {
	raw := object.get(resource, "iam_database_authentication_enabled", null)
	is_string(raw)
	not is_template(raw)
} else = "unknown (dynamic attribute; evaluated value unavailable)" {
	has_dynamic(resource, "iam_database_authentication_enabled")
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
