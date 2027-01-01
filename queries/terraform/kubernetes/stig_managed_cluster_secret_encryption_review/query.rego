package Cx

import data.generic.common as common_lib

managed_cluster_types := {
	"aws_eks_cluster",
	"google_container_cluster",
	"azurerm_kubernetes_cluster",
}

CxPolicy[result] {
	doc := input.document[i]
	resource_type := managed_cluster_types[_]
	resource := doc.resource[resource_type][name]
	observation := encryption_observation(resource_type, resource)

	result := {
		"documentId": doc.id,
		"resourceType": resource_type,
		"resourceName": name,
		"searchKey": sprintf("%s[%s].%s", [resource_type, name, observation.path]),
		"searchLine": common_lib.build_search_line(array.concat(["resource", resource_type, name], observation.line_path), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review this declared managed-cluster encryption configuration as a possible V-274882 observation; this INFO signal is not a compliance determination",
		"keyActualValue": sprintf("%s. Provider-specific configuration does not establish Kubernetes API-server encryption-provider ordering, deployment applicability, or effective encryption.", [observation.status]),
	}
}

encryption_observation("aws_eks_cluster", resource) = {"path": "encryption_config.resources", "line_path": ["encryption_config", "resources"], "status": status} {
	config := block_entry(resource, "encryption_config")
	resources := object.get(config, "resources", null)
	is_array(resources)
	resources[_] == "secrets"
	status := "EKS encryption_config declares resources including secrets"
} else = {"path": "encryption_config.resources", "line_path": ["encryption_config", "resources"], "status": "EKS encryption_config resources are unknown"} {
	config := block_entry(resource, "encryption_config")
	resources := object.get(config, "resources", null)
	not is_array(resources)
} else = {"path": "encryption_config.resources", "line_path": ["encryption_config", "resources"], "status": "EKS encryption_config resources are declared without a secrets entry"} {
	config := block_entry(resource, "encryption_config")
	resources := object.get(config, "resources", [])
	is_array(resources)
	not secret_resource_declared(resources)
} else = {"path": "encryption_config", "line_path": [], "status": "encryption_config is not declared; defaults and effective encryption are unknown"} {
	not has_key(resource, "encryption_config")
	not has_dynamic(resource, "encryption_config")
} else = {"path": "dynamic.encryption_config", "line_path": ["dynamic", "encryption_config"], "status": "dynamic encryption_config is declared; evaluated resources are unknown"} {
	has_dynamic(resource, "encryption_config")
}

encryption_observation("google_container_cluster", resource) = {"path": "database_encryption.state", "line_path": ["database_encryption", "state"], "status": status} {
	config := block_entry(resource, "database_encryption")
	state := object.get(config, "state", null)
	is_string(state)
	not is_template(state)
	status := sprintf("GKE database_encryption state is declared as %s", [state])
} else = {"path": "database_encryption.state", "line_path": ["database_encryption", "state"], "status": "GKE database_encryption state is unknown"} {
	config := block_entry(resource, "database_encryption")
	state := object.get(config, "state", null)
	not is_string(state)
} else = {"path": "database_encryption.state", "line_path": ["database_encryption", "state"], "status": "GKE database_encryption state is unknown"} {
	config := block_entry(resource, "database_encryption")
	state := object.get(config, "state", null)
	is_template(state)
} else = {"path": "database_encryption", "line_path": [], "status": "database_encryption is not declared; defaults and effective encryption are unknown"} {
	not has_key(resource, "database_encryption")
	not has_dynamic(resource, "database_encryption")
} else = {"path": "dynamic.database_encryption", "line_path": ["dynamic", "database_encryption"], "status": "dynamic database_encryption is declared; evaluated state is unknown"} {
	has_dynamic(resource, "database_encryption")
}

encryption_observation("azurerm_kubernetes_cluster", resource) = {"path": "key_management_service.key_vault_key_id", "line_path": ["key_management_service", "key_vault_key_id"], "status": status} {
	config := block_entry(resource, "key_management_service")
	key_id := object.get(config, "key_vault_key_id", null)
	is_string(key_id)
	not is_template(key_id)
	status := "AKS key_management_service declares a Key Vault key identifier"
} else = {"path": "key_management_service.key_vault_key_id", "line_path": ["key_management_service", "key_vault_key_id"], "status": "AKS key_management_service key identifier is unknown"} {
	config := block_entry(resource, "key_management_service")
	key_id := object.get(config, "key_vault_key_id", null)
	not is_string(key_id)
} else = {"path": "key_management_service.key_vault_key_id", "line_path": ["key_management_service", "key_vault_key_id"], "status": "AKS key_management_service key identifier is unknown"} {
	config := block_entry(resource, "key_management_service")
	key_id := object.get(config, "key_vault_key_id", null)
	is_template(key_id)
} else = {"path": "key_management_service", "line_path": [], "status": "key_management_service is not declared; defaults and effective encryption are unknown"} {
	not has_key(resource, "key_management_service")
	not has_dynamic(resource, "key_management_service")
} else = {"path": "dynamic.key_management_service", "line_path": ["dynamic", "key_management_service"], "status": "dynamic key_management_service is declared; evaluated key configuration is unknown"} {
	has_dynamic(resource, "key_management_service")
}

block_entry(resource, field) = entry {
	entry := resource[field]
	is_object(entry)
} else = entry {
	entries := resource[field]
	is_array(entries)
	entry := entries[0]
	is_object(entry)
}

secret_resource_declared(resources) {
	resources[_] == "secrets"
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
	is_string(value)
	contains(value, "${")
} else {
	is_string(value)
	contains(value, "{{")
} else {
	is_string(value)
	contains(value, "{%")
}
