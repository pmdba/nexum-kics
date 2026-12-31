package Cx

import data.generic.common as common_lib

resource_types := {"iosxe_ntp", "nxos_ntp"}

CxPolicy[result] {
	doc := input.document[i]
	resource_type := resource_types[_]
	resource := doc.resource[resource_type][name]
	result := {
		"documentId": doc.id,
		"resourceType": resource_type,
		"resourceName": name,
		"searchKey": sprintf("%s[%s].NTP authentication and sources", [resource_type, name]),
		"searchLine": common_lib.build_search_line(["resource", resource_type, name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared NTP authentication and time-source settings",
		"keyActualValue": sprintf("NTP authentication=%s; authentication keys=%s; servers=%s; peers=%s; server_vrfs=%s; peer_vrfs=%s; master=%s. NDM V-202112/V-264307/V-264308 declarations only; approved cryptography, authoritative source, frequency, effective synchronization, applicability and deployed state require external review.", [
			authentication_status(resource, resource_type),
			collection_status(resource, "authentication_keys"),
			collection_status(resource, "servers"),
			collection_status(resource, "peers"),
			collection_status(resource, "server_vrfs"),
			collection_status(resource, "peer_vrfs"),
			value_status(resource, "master"),
		]),
	}
}

authentication_status(resource, "iosxe_ntp") = status {
	status := value_status(resource, "authenticate")
}

authentication_status(resource, "nxos_ntp") = status {
	status := value_status(resource, "authentication_state")
}

value_status(obj, key) = status {
	has_key(obj, key)
	value := obj[key]
	is_boolean(value)
	status := sprintf("declared %v", [value])
} else = status {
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
	object.keys(obj)[_] == key
}

is_template(value) {
	contains(value, "{{")
} else {
	contains(value, "${")
}
