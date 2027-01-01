package Cx

import data.generic.common as common_lib
import data.generic.ansible as ansible_lib

database_modules := {
	"amazon.aws.rds_instance": "storage_encrypted",
	"rds_instance": "storage_encrypted",
	"amazon.aws.rds_cluster": "storage_encrypted",
	"rds_cluster": "storage_encrypted",
}

cloud_sql_modules := {
	"google.cloud.gcp_sql_instance",
	"gcp_sql_instance",
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := object.keys(database_modules)[_]
	params := task[module]
	is_object(params)
	field := database_modules[module]
	encryption := encryption_observation(params, field)
	task_name := object.get(task, "name", "unnamed AWS RDS task")
	not task_is_absent(params)

	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": task_name,
		"searchKey": sprintf("%s[%s].%s", [module, task_name, field]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review this declared AWS RDS storage-encryption setting for V-206570, V-206604, and V-206605; INFO does not establish DBMS-level protection, scope, integrity, or compliance",
		"keyActualValue": sprintf("AWS RDS task storage_encrypted=%s. Task execution, effective encryption, data scope, key approval, integrity protection, and physical safeguards are not established.", [encryption]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := cloud_sql_modules[_]
	params := task[module]
	is_object(params)
	encryption_key := cloud_sql_key_observation(params)
	task_name := object.get(task, "name", "unnamed Google Cloud SQL task")
	not task_is_absent(params)

	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": task_name,
		"searchKey": sprintf("%s[%s].disk_encryption_configuration.kms_key_name", [module, task_name]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review this declared Cloud SQL disk-encryption key setting for V-206570, V-206604, and V-206605; INFO does not establish effective encryption or compliance",
		"keyActualValue": sprintf("Google Cloud SQL task disk_encryption_configuration.kms_key_name=%s. Task execution, required key permissions, effective encryption, key approval, and physical safeguards are not established.", [encryption_key]),
	}
}

cloud_sql_key_observation(params) = value {
	encryption := object.get(params, "disk_encryption_configuration", null)
	is_object(encryption)
	raw := object.get(encryption, "kms_key_name", null)
	is_string(raw)
	not is_template(raw)
	value := raw
} else = "unknown (not declared; no Ansible value or effective key is inferred)" {
	not has_key(params, "disk_encryption_configuration")
} else = "unknown (not declared; no Ansible value or effective key is inferred)" {
	encryption := object.get(params, "disk_encryption_configuration", null)
	is_object(encryption)
	not has_key(encryption, "kms_key_name")
} else = "unknown (null or unsupported value)" {
	encryption := object.get(params, "disk_encryption_configuration", null)
	is_object(encryption)
	raw := object.get(encryption, "kms_key_name", null)
	raw == null
	has_key(encryption, "kms_key_name")
} else = "unknown (expression or template)" {
	encryption := object.get(params, "disk_encryption_configuration", null)
	is_object(encryption)
	raw := object.get(encryption, "kms_key_name", null)
	is_string(raw)
	is_template(raw)
} else = "unknown (null, expression, or unsupported configuration)" {
	encryption := object.get(params, "disk_encryption_configuration", null)
	encryption == null
	has_key(params, "disk_encryption_configuration")
} else = "unknown (unsupported disk_encryption_configuration value)" {
	encryption := object.get(params, "disk_encryption_configuration", null)
	not is_object(encryption)
	encryption != null
}

encryption_observation(params, field) = value {
	raw := object.get(params, field, null)
	is_boolean(raw)
	value := sprintf("%v", [raw])
} else = "unknown (not declared; no Ansible value inferred)" {
	not has_key(params, field)
} else = "unknown (null or non-boolean)" {
	raw := object.get(params, field, null)
	not is_boolean(raw)
	not is_string(raw)
} else = "unknown (expression or template)" {
	raw := object.get(params, field, null)
	is_string(raw)
	is_template(raw)
} else = "unknown (non-literal value)" {
	raw := object.get(params, field, null)
	is_string(raw)
	not is_template(raw)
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
