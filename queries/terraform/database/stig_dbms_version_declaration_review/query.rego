package Cx

import data.generic.common as common_lib

database_resources := {
	"aws_db_instance": {"engine_field": "engine", "version_field": "engine_version", "engine_label": ""},
	"aws_rds_cluster": {"engine_field": "engine", "version_field": "engine_version", "engine_label": ""},
	"azurerm_postgresql_flexible_server": {"engine_field": "", "version_field": "version", "engine_label": "PostgreSQL"},
	"google_sql_database_instance": {"engine_field": "", "version_field": "database_version", "engine_label": "engine encoded in database_version"},
	"oci_database_autonomous_database": {"engine_field": "", "version_field": "db_version", "engine_label": "Oracle Autonomous Database"},
}

CxPolicy[result] {
	doc := input.document[i]
	resource_type := object.keys(database_resources)[_]
	resource := doc.resource[resource_type][name]
	schema := database_resources[resource_type]
	engine := engine_observation(resource, schema)
	version := field_observation(resource, schema.version_field, "")

	result := {
		"documentId": doc.id,
		"resourceType": resource_type,
		"resourceName": name,
		"searchKey": sprintf("%s[%s].%s", [resource_type, name, schema.version_field]),
		"searchLine": common_lib.build_search_line(["resource", resource_type, name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review the declared engine/version for V-278969; this INFO observation does not determine vendor support or compliance",
		"keyActualValue": sprintf("engine=%s; version=%s. IaC does not establish the running DBMS version or vendor support lifecycle.", [engine, version]),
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
	not has_dynamic(resource, field)
} else = sprintf("unknown (null or non-scalar; %s)", [default_text(documented_default)]) {
	raw := object.get(resource, field, null)
	not is_string(raw)
	not is_number(raw)
	not has_dynamic(resource, field)
} else = sprintf("unknown (expression or template; %s)", [default_text(documented_default)]) {
	raw := object.get(resource, field, null)
	is_string(raw)
	is_template(raw)
} else = sprintf("unknown (dynamic %s block; evaluated value unavailable)", [field]) {
	has_dynamic(resource, field)
}

default_text("") = "provider/service default or runtime value not established"

default_text(value) = sprintf("documented default %s", [value]) {
	value != ""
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
