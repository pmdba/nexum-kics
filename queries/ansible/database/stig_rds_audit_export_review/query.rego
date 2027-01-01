package Cx

import data.generic.common as common_lib
import data.generic.ansible as ansible_lib

database_modules := {
	"amazon.aws.rds_instance": true,
	"rds_instance": true,
	"amazon.aws.rds_cluster": true,
	"rds_cluster": true,
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := object.keys(database_modules)[_]
	params := task[module]
	is_object(params)
	field := exports_field(params)
	exports := exports_observation(params, field)
	task_name := object.get(task, "name", "unnamed AWS RDS task")
	not task_is_absent(params)

	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": task_name,
		"searchKey": sprintf("%s[%s].%s", [module, task_name, field]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review the declared AWS RDS log-export list for relevance to V-206642; INFO does not establish audit-event export, a separate facility, timing, delivery, or compliance",
		"keyActualValue": sprintf("AWS RDS task %s=%s. Task execution, inclusion of audit events, engine-supported export types, a separate facility, delivery timing, and operational health are not established.", [field, exports]),
	}
}

exports_field(params) = "enable_cloudwatch_logs_exports" {
	has_key(params, "enable_cloudwatch_logs_exports")
}

exports_field(params) = "cloudwatch_log_exports" {
	not has_key(params, "enable_cloudwatch_logs_exports")
	has_key(params, "cloudwatch_log_exports")
}

exports_field(params) = "enable_cloudwatch_logs_exports" {
	not has_key(params, "enable_cloudwatch_logs_exports")
	not has_key(params, "cloudwatch_log_exports")
}

exports_observation(params, field) = value {
	raw := object.get(params, field, null)
	is_array(raw)
	not has_template_member(raw)
	not has_non_string_member(raw)
	value := sprintf("%v", [raw])
} else = "unknown (not declared; no export is inferred)" {
	not has_key(params, field)
} else = "unknown (null or non-list value)" {
	raw := object.get(params, field, null)
	not is_array(raw)
	not is_string(raw)
} else = "unknown (expression or template)" {
	raw := object.get(params, field, null)
	is_string(raw)
} else = "unknown (one or more export values contain an expression or template)" {
	raw := object.get(params, field, null)
	is_array(raw)
	has_template_member(raw)
} else = "unknown (non-literal list value)" {
	raw := object.get(params, field, null)
	is_array(raw)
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

task_is_absent(params) {
	object.get(params, "state", "") == "absent"
}

has_key(obj, key) {
	is_object(obj)
	object.keys(obj)[_] == key
}

is_template(value) {
	contains(value, "{{")
} else {
	contains(value, "{%")
}
