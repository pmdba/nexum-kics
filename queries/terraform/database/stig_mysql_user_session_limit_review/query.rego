package Cx

import data.generic.common as common_lib

CxPolicy[result] {
	doc := input.document[i]
	resource := doc.resource.mysql_user[name]
	value := limit_observation(resource)

	result := {
		"documentId": doc.id,
		"resourceType": "mysql_user",
		"resourceName": name,
		"searchKey": sprintf("mysql_user[%s].max_user_connections", [name]),
		"searchLine": common_lib.build_search_line(["resource", "mysql_user", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review the declared MySQL account connection limit for V-206519; this INFO signal does not assess an organization-defined threshold",
		"keyActualValue": sprintf("MySQL user max_user_connections=%s. Engine version, account applicability, global fallback, effective limits, and the organization-defined threshold are not established.", [value]),
	}
}

limit_observation(resource) = "unknown (dynamic block)" {
	dynamic := object.get(resource, "dynamic", {})
	is_object(dynamic)
	has_key(dynamic, "max_user_connections")
} else = "unknown (not declared; provider documents default 0)" {
	not has_key(resource, "max_user_connections")
} else = value {
	limit := resource.max_user_connections
	is_number(limit)
	value := sprintf("%v", [limit])
} else = "unknown (null, expression, or non-numeric)" {
	true
}

has_key(obj, key) {
	is_object(obj)
	object.keys(obj)[_] == key
}
