package Cx

import data.generic.common as common_lib

resource_types := {"iosxe_snmp_server", "nxos_snmp"}

CxPolicy[result] {
	doc := input.document[i]
	resource_type := resource_types[_]
	resource := doc.resource[resource_type][name]
	result := {
		"documentId": doc.id,
		"resourceType": resource_type,
		"resourceName": name,
		"searchKey": sprintf("%s[%s].SNMP authentication review", [resource_type, name]),
		"searchLine": common_lib.build_search_line(["resource", resource_type, name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared SNMP user authentication algorithm settings",
		"keyActualValue": sprintf("SNMP user declarations=%s; per-user authentication fields=%v. NDM V-202111 declaration review only; FIPS validation, crypto-module mode, product applicability, effective SNMP access and deployed state require external evidence. Terraform expressions and dynamic blocks are not evaluated.", [
			user_collection_status(resource, resource_type),
			algorithm_details(resource, resource_type),
		]),
	}
}

user_collection_status(resource, "iosxe_snmp_server") = status {
	collection_status(resource, "users") == "not declared"
	status := "not declared"
} else = status {
	collection_status(resource, "users") == "unknown"
	status := "unknown (null, expression or unsupported collection shape)"
} else = status {
	value := resource["users"]
	is_array(value)
	status := sprintf("%d literal entries", [count(value)])
}

user_collection_status(resource, "nxos_snmp") = status {
	collection_status(resource, "local_users") == "not declared"
	status := "not declared"
} else = status {
	collection_status(resource, "local_users") == "unknown"
	status := "unknown (null, expression or unsupported collection shape)"
} else = status {
	value := resource["local_users"]
	is_object(value)
	status := sprintf("%d literal entries", [count(object.keys(value))])
}

algorithm_details(resource, "iosxe_snmp_server") = details {
	users := resource["users"]
	is_array(users)
	details := [iosxe_user_algorithm(user) | user := users[_]]
} else = "unknown" {
	collection_status(resource, "users") == "unknown"
} else = "not declared" {
	collection_status(resource, "users") == "not declared"
}

algorithm_details(resource, "nxos_snmp") = details {
	users := resource["local_users"]
	is_object(users)
	details := [nxos_user_algorithm(users[name]) | name := object.keys(users)[_]]
} else = "unknown" {
	collection_status(resource, "local_users") == "unknown"
} else = "not declared" {
	collection_status(resource, "local_users") == "not declared"
}

iosxe_user_algorithm(user) = details {
	details := sprintf("v3_auth_algorithm=%s; v3_auth_sha2=%s", [
		field_status(user, "v3_auth_algorithm"),
		field_status(user, "v3_auth_sha2"),
	])
} else = "unknown user entry" {
	not is_object(user)
}

nxos_user_algorithm(user) = details {
	details := sprintf("authentication_type=%s", [field_status(user, "authentication_type")])
} else = "unknown user entry" {
	not is_object(user)
}

field_status(obj, key) = status {
	has_key(obj, key)
	value := obj[key]
	is_string(value)
	not is_template(value)
	status := sprintf("declared %s", [value])
} else = "unknown" {
	has_key(obj, key)
} else = "not declared"

collection_status(obj, key) = status {
	has_key(obj, key)
	value := obj[key]
	is_array(value)
	status := sprintf("declared %d entries", [count(value)])
} else = status {
	has_key(obj, key)
	value := obj[key]
	is_object(value)
	status := sprintf("declared %d entries", [count(object.keys(value))])
} else = "unknown" {
	has_key(obj, key)
} else = "not declared"

has_key(obj, key) {
	is_object(obj)
	object.keys(obj)[_] == key
}

is_template(value) {
	contains(value, "{{")
} else {
	contains(value, "${")
}
