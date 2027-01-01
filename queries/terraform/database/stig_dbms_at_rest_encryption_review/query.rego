package Cx

import data.generic.common as common_lib

db_resources := {"aws_db_instance", "aws_rds_cluster"}

CxPolicy[result] {
	doc := input.document[i]
	resource := doc.resource.azurerm_mssql_database[name]
	encryption := azure_tde_observation(resource)

	result := {
		"documentId": doc.id,
		"resourceType": "azurerm_mssql_database",
		"resourceName": name,
		"searchKey": sprintf("azurerm_mssql_database[%s].transparent_data_encryption_enabled", [name]),
		"searchLine": common_lib.build_search_line(["resource", "azurerm_mssql_database", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review this declared Azure SQL TDE setting for V-206570, V-206604, and V-206605; INFO does not establish DBMS-level protection, scope, integrity, or compliance",
		"keyActualValue": sprintf("Azure SQL transparent_data_encryption_enabled=%s. IaC does not establish effective TDE, key approval, integrity protection, or physical safeguards.", [encryption]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	resource := doc.resource.google_sql_database_instance[name]
	encryption_key := cloud_sql_key_observation(resource)

	result := {
		"documentId": doc.id,
		"resourceType": "google_sql_database_instance",
		"resourceName": name,
		"searchKey": sprintf("google_sql_database_instance[%s].encryption_key_name", [name]),
		"searchLine": common_lib.build_search_line(["resource", "google_sql_database_instance", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review this declared Cloud SQL CMEK key setting for V-206570, V-206604, and V-206605; INFO does not establish effective encryption or compliance",
		"keyActualValue": sprintf("Google Cloud SQL encryption_key_name=%s. IaC does not establish required key permissions, effective encryption, key approval, or physical safeguards.", [encryption_key]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	resource_type := db_resources[_]
	resource := doc.resource[resource_type][name]
	encryption := encryption_observation(resource)

	result := {
		"documentId": doc.id,
		"resourceType": resource_type,
		"resourceName": name,
		"searchKey": sprintf("%s[%s].storage_encrypted", [resource_type, name]),
		"searchLine": common_lib.build_search_line(["resource", resource_type, name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review this declared AWS RDS storage-encryption setting for V-206570, V-206604, and V-206605; INFO does not establish DBMS-level protection, scope, integrity, or compliance",
		"keyActualValue": sprintf("AWS RDS storage_encrypted=%s. IaC does not establish effective encryption, data scope, key approval, integrity protection, or physical safeguards.", [encryption]),
	}
}

azure_tde_observation(resource) = value {
	raw := object.get(resource, "transparent_data_encryption_enabled", null)
	is_boolean(raw)
	value := sprintf("%v", [raw])
} else = "unknown (not declared; AzureRM documents default true; deployed TDE state is not inferred)" {
	not has_key(resource, "transparent_data_encryption_enabled")
} else = "unknown (null or non-boolean)" {
	raw := object.get(resource, "transparent_data_encryption_enabled", null)
	raw == null
	has_key(resource, "transparent_data_encryption_enabled")
} else = "unknown (expression or template)" {
	raw := object.get(resource, "transparent_data_encryption_enabled", null)
	is_string(raw)
	is_template(raw)
} else = "unknown (non-boolean literal)" {
	raw := object.get(resource, "transparent_data_encryption_enabled", null)
	is_string(raw)
	not is_template(raw)
}

cloud_sql_key_observation(resource) = value {
	raw := object.get(resource, "encryption_key_name", null)
	is_string(raw)
	not is_template(raw)
	value := raw
} else = "unknown (not declared; CMEK is optional and effective encryption is not inferred)" {
	not has_key(resource, "encryption_key_name")
} else = "unknown (null or unsupported value)" {
	raw := object.get(resource, "encryption_key_name", null)
	raw == null
	has_key(resource, "encryption_key_name")
} else = "unknown (expression or template)" {
	raw := object.get(resource, "encryption_key_name", null)
	is_string(raw)
	is_template(raw)
} else = "unknown (unsupported value)" {
	raw := object.get(resource, "encryption_key_name", null)
	not is_string(raw)
	raw != null
}

encryption_observation(resource) = value {
	raw := object.get(resource, "storage_encrypted", null)
	is_boolean(raw)
	value := sprintf("%v", [raw])
} else = "unknown (not declared; defaults vary by resource/mode/source and effective state is not inferred)" {
	not has_key(resource, "storage_encrypted")
	not has_dynamic(resource, "storage_encrypted")
} else = "unknown (null or non-boolean)" {
	raw := object.get(resource, "storage_encrypted", null)
	not is_boolean(raw)
	not is_string(raw)
	not has_dynamic(resource, "storage_encrypted")
} else = "unknown (expression or template)" {
	raw := object.get(resource, "storage_encrypted", null)
	is_string(raw)
	is_template(raw)
} else = "unknown (non-boolean literal)" {
	raw := object.get(resource, "storage_encrypted", null)
	is_string(raw)
	not is_template(raw)
} else = "unknown (dynamic storage_encrypted block; evaluated value unavailable)" {
	has_dynamic(resource, "storage_encrypted")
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
