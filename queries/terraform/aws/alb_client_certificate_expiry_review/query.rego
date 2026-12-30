package Cx

import data.generic.common as common_lib

CxPolicy[result] {
	doc := input.document[i]
	listener := doc.resource.aws_lb_listener[name]
	has_mutual_authentication(listener)
	review_needed(listener)
	result := {
		"documentId": doc.id,
		"resourceType": "aws_lb_listener",
		"resourceName": name,
		"searchKey": sprintf("aws_lb_listener[%s]", [name]),
		"searchLine": common_lib.build_search_line(["resource", "aws_lb_listener", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review client certificate validity handling and applicability",
		"keyActualValue": sprintf("Mutual authentication mode=%s; client certificate expiry ignored=%s; configuration=%s. Applicability and revocation checking require review.", [mode_status(listener), expiry_status(listener), configuration_status(listener)]),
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
	mode == "verify"
} else = mode {
	auth := object.get(listener, "mutual_authentication", null)
	is_object(auth)
	mode := object.get(auth, "mode", null)
	mode == "off"
} else = mode {
	auth := object.get(listener, "mutual_authentication", null)
	is_object(auth)
	mode := object.get(auth, "mode", null)
	mode == "passthrough"
} else = "unknown" {
	true
}

expiry_status(listener) = "unknown" {
	auth := object.get(listener, "mutual_authentication", null)
	not is_object(auth)
} else = "false (default)" {
	mode_status(listener) == "verify"
	object.get(listener.mutual_authentication, "ignore_client_certificate_expiry", null) == null
} else = "not declared" {
	object.get(listener.mutual_authentication, "ignore_client_certificate_expiry", null) == null
} else = "true" {
	listener.mutual_authentication.ignore_client_certificate_expiry == true
} else = "false" {
	listener.mutual_authentication.ignore_client_certificate_expiry == false
} else = "unknown" {
	true
}

configuration_status(listener) = "unknown" {
	has_dynamic_mutual_authentication(listener)
} else = "unknown" {
	mode_status(listener) == "unknown"
} else = "unknown" {
	mode_status(listener) != "verify"
	expiry_status(listener) != "not declared"
} else = "statically declared" {
	true
}

review_needed(listener) {
	configuration_status(listener) == "unknown"
} {
	mode_status(listener) == "verify"
	expiry_status(listener) == "true"
} {
	mode_status(listener) == "verify"
	expiry_status(listener) == "unknown"
}
