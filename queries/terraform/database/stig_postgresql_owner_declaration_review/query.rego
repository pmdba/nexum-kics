package Cx

import data.generic.common as common_lib

CxPolicy[result] {
	doc := input.document[i]
	resource := doc.resource.postgresql_database[name]
	observation := owner_observation(resource, "owner")

	result := {
		"documentId": doc.id,
		"resourceType": "postgresql_database",
		"resourceName": name,
		"searchKey": sprintf("postgresql_database[%s].owner", [name]),
		"searchLine": common_lib.build_search_line(["resource", "postgresql_database", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review the declared PostgreSQL database owner against the approved owner roster for V-206547; this INFO signal does not determine authorization",
		"keyActualValue": sprintf("PostgreSQL database owner=%s. IaC does not establish approval, deployed ownership, or owners of every database object.", [observation]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	resource := doc.resource.postgresql_schema[name]
	observation := owner_observation(resource, "owner")

	result := {
		"documentId": doc.id,
		"resourceType": "postgresql_schema",
		"resourceName": name,
		"searchKey": sprintf("postgresql_schema[%s].owner", [name]),
		"searchLine": common_lib.build_search_line(["resource", "postgresql_schema", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review the declared PostgreSQL schema owner against the approved owner roster for V-206547; this INFO signal does not determine authorization",
		"keyActualValue": sprintf("PostgreSQL schema owner=%s. IaC does not establish approval, deployed ownership, or owners of every database object.", [observation]),
	}
}

owner_observation(resource, field) = value {
	owner := object.get(resource, field, null)
	is_string(owner)
	not is_template(owner)
	value := owner
} else = "unknown (not declared; provider/default execution identity is not inferred)" {
	not has_key(resource, field)
} else = "unknown (null or unsupported value)" {
	owner := object.get(resource, field, null)
	owner == null
} else = "unknown (expression or template)" {
	owner := object.get(resource, field, null)
	is_string(owner)
	is_template(owner)
} else = "unknown (unsupported owner value)" {
	owner := object.get(resource, field, null)
	not is_string(owner)
	owner != null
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
