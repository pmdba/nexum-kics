package Cx

import data.generic.common as common_lib

CxPolicy[result] {
	doc := input.document[i]
	listener := doc.resource.aws_lb_listener[name]
	has_mutual_authentication(listener)
	result := {
		"documentId": doc.id,
		"resourceType": "aws_lb_listener",
		"resourceName": name,
		"searchKey": sprintf("aws_lb_listener[%s]", [name]),
		"searchLine": common_lib.build_search_line(["resource", "aws_lb_listener", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review client authentication and approved revocation source",
		"keyActualValue": sprintf("Mutual authentication mode=%s; trust store=%s; configuration=%s. Applicability, backend validation and approved revocation source require review.", [mode_status(listener), trust_store_status(listener), configuration_status(listener)]),
	}
}

has_key(obj, key) {
	is_object(obj)
	object.keys(obj)[_] == key
}

has_dynamic_mutual_authentication(listener) {
	dynamic := object.get(listener, "dynamic", {})
	has_key(dynamic, "mutual_authentication")
}

has_mutual_authentication(listener) {
	has_key(listener, "mutual_authentication")
} {
	has_dynamic_mutual_authentication(listener)
}

mode_status(listener) = mode {
	auth := object.get(listener, "mutual_authentication", null)
	is_object(auth)
	mode := object.get(auth, "mode", null)
	{"off", "passthrough", "verify"}[mode]
} else = "unknown" {
	true
}

trust_store_status(listener) = "unknown" {
	auth := object.get(listener, "mutual_authentication", null)
	not is_object(auth)
} else = "not declared" {
	object.get(listener.mutual_authentication, "trust_store_arn", null) == null
} else = "declared" {
	value := listener.mutual_authentication.trust_store_arn
	is_string(value)
	value != ""
	not contains(value, "${")
	not contains(value, "{{")
	not contains(value, "{%")
	not contains(value, "{#")
} else = "unknown" {
	true
}

configuration_status(listener) = "unknown" {
	has_dynamic_mutual_authentication(listener)
} else = "unknown" {
	mode_status(listener) == "unknown"
} else = "unknown" {
	mode_status(listener) == "verify"
	trust_store_status(listener) != "declared"
} else = "unknown" {
	mode_status(listener) != "verify"
	trust_store_status(listener) != "not declared"
} else = "statically declared" {
	true
}
