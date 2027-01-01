package Cx

import data.generic.common as common_lib

db_resources := {"aws_db_instance", "aws_rds_cluster"}

CxPolicy[result] {
	doc := input.document[i]
	resource_type := db_resources[_]
	resource := doc.resource[resource_type][name]
	exports := exports_observation(resource)

	result := {
		"documentId": doc.id,
		"resourceType": resource_type,
		"resourceName": name,
		"searchKey": sprintf("%s[%s].enabled_cloudwatch_logs_exports", [resource_type, name]),
		"searchLine": common_lib.build_search_line(["resource", resource_type, name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review the declared AWS RDS log-export list for relevance to V-206642; INFO does not establish audit-event export, a separate facility, timing, delivery, or compliance",
		"keyActualValue": sprintf("AWS RDS enabled_cloudwatch_logs_exports=%s. IaC does not establish that audit events are included, an export type is supported for the engine, a separate facility receives it, or delivery meets the required timing.", [exports]),
	}
}

exports_observation(resource) = value {
	raw := object.get(resource, "enabled_cloudwatch_logs_exports", null)
	is_array(raw)
	not has_template_member(raw)
	not has_non_string_member(raw)
	value := sprintf("%v", [raw])
} else = "unknown (not declared; no export is inferred)" {
	not has_key(resource, "enabled_cloudwatch_logs_exports")
	not has_dynamic(resource, "enabled_cloudwatch_logs_exports")
} else = "unknown (null or non-list value)" {
	raw := object.get(resource, "enabled_cloudwatch_logs_exports", null)
	not is_array(raw)
	not is_string(raw)
	not has_dynamic(resource, "enabled_cloudwatch_logs_exports")
} else = "unknown (expression or template)" {
	raw := object.get(resource, "enabled_cloudwatch_logs_exports", null)
	is_string(raw)
} else = "unknown (one or more export values contain an expression or template)" {
	raw := object.get(resource, "enabled_cloudwatch_logs_exports", null)
	is_array(raw)
	has_template_member(raw)
} else = "unknown (one or more export values are not strings)" {
	raw := object.get(resource, "enabled_cloudwatch_logs_exports", null)
	is_array(raw)
	has_non_string_member(raw)
} else = "unknown (dynamic enabled_cloudwatch_logs_exports block; evaluated value unavailable)" {
	has_dynamic(resource, "enabled_cloudwatch_logs_exports")
}

has_template_member(values) {
	value := values[_]
	is_string(value)
	is_template(value)
}

has_non_string_member(values) {
	value := values[_]
	not is_string(value)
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
