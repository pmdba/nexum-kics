package Cx

import data.generic.common as common_lib
import data.generic.ansible as ansible_lib

database_modules := {
	"amazon.aws.rds_instance": {"engine_field": "engine", "version_field": "engine_version", "engine_label": ""},
	"rds_instance": {"engine_field": "engine", "version_field": "engine_version", "engine_label": ""},
	"amazon.aws.rds_cluster": {"engine_field": "engine", "version_field": "engine_version", "engine_label": ""},
	"rds_cluster": {"engine_field": "engine", "version_field": "engine_version", "engine_label": ""},
	"azure.azcollection.azure_rm_postgresqlflexibleserver": {"engine_field": "", "version_field": "version", "engine_label": "PostgreSQL"},
	"azure_rm_postgresqlflexibleserver": {"engine_field": "", "version_field": "version", "engine_label": "PostgreSQL"},
	"google.cloud.gcp_sql_instance": {"engine_field": "", "version_field": "database_version", "engine_label": "engine encoded in database_version"},
	"gcp_sql_instance": {"engine_field": "", "version_field": "database_version", "engine_label": "engine encoded in database_version"},
	"oracle.oci.oci_database_autonomous_database": {"engine_field": "", "version_field": "db_version", "engine_label": "Oracle Autonomous Database"},
	"oci_database_autonomous_database": {"engine_field": "", "version_field": "db_version", "engine_label": "Oracle Autonomous Database"},
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := object.keys(database_modules)[_]
	params := task[module]
	is_object(params)
	schema := database_modules[module]
	engine := engine_observation(params, schema)
	version := field_observation(params, schema.version_field, module_default(module))
	task_name := object.get(task, "name", "unnamed database task")
	not task_is_absent(params)

	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": task_name,
		"searchKey": sprintf("%s[%s].%s", [module, task_name, schema.version_field]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review the declared engine/version for V-278969; this INFO observation does not determine vendor support or compliance",
		"keyActualValue": sprintf("engine=%s; version=%s. The task declaration does not establish execution, the running DBMS version, or vendor support lifecycle.", [engine, version]),
	}
}

engine_observation(resource, schema) = value {
	schema.engine_label != ""
	value := schema.engine_label
} else = value {
	schema.engine_field != ""
	value := field_observation(resource, schema.engine_field, "")
} else = "unknown (engine not identified by this property)"

field_observation(resource, field, documented_default) = value {
	raw := object.get(resource, field, null)
	is_string(raw)
	raw != ""
	not is_template(raw)
	value := sprintf("%v", [raw])
} else = value {
	raw := object.get(resource, field, null)
	is_number(raw)
	value := sprintf("%v", [raw])
} else = sprintf("unknown (not declared; %s)", [default_text(documented_default)]) {
	not has_key(resource, field)
} else = sprintf("unknown (null or non-scalar; %s)", [default_text(documented_default)]) {
	raw := object.get(resource, field, null)
	not is_string(raw)
	not is_number(raw)
} else = sprintf("unknown (expression or template; %s)", [default_text(documented_default)]) {
	raw := object.get(resource, field, null)
	is_string(raw)
	is_template(raw)
}

module_default(module) = "module documentation lists MYSQL_5_6 default" {
	module == "google.cloud.gcp_sql_instance"
} else = "module documentation lists MYSQL_5_6 default" {
	module == "gcp_sql_instance"
} else = "" {
	true
}

default_text("") = "provider/service default or runtime value not established"

default_text(value) = value {
	value != ""
}

task_is_absent(params) {
	object.get(params, "state", "") == "absent"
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
