package Cx

import data.generic.common as common_lib

CxPolicy[result] {
	doc := input.document[i]
	config := doc.resource.aws_networkfirewall_logging_configuration[name]
	review_needed(config)
	result := {
		"documentId": doc.id,
		"resourceType": "aws_networkfirewall_logging_configuration",
		"resourceName": name,
		"searchKey": sprintf("aws_networkfirewall_logging_configuration[%s]", [name]),
		"searchLine": common_lib.build_search_line(["resource", "aws_networkfirewall_logging_configuration", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review Network Firewall alert and flow monitoring",
		"keyActualValue": sprintf("ALERT=%s; FLOW=%s; unresolved configuration=%s. Other monitoring may exist.", [type_status(config, "ALERT"), type_status(config, "FLOW"), unknown_status(config)]),
	}
}

review_needed(config) {
	type_status(config, "ALERT") != "declared"
} {
	type_status(config, "FLOW") != "declared"
} {
	unknown_logging(config)
}

type_status(config, log_type) = "declared" {
	entries := destinations(config)
	entries[_].log_type == log_type
} else = "unknown" {
	unknown_logging(config)
} else = "not declared" {
	true
}

unknown_status(config) = "yes" {
	unknown_logging(config)
} else = "no" {
	true
}

destinations(config) = [entry] {
	logging := object.get(config, "logging_configuration", null)
	is_object(logging)
	entry := object.get(logging, "log_destination_config", null)
	is_object(entry)
} else = entries {
	logging := object.get(config, "logging_configuration", null)
	is_object(logging)
	entries := object.get(logging, "log_destination_config", null)
	is_array(entries)
} else = [] {
	true
}

unknown_logging(config) {
	not is_object(object.get(config, "logging_configuration", null))
} {
	dynamic := object.get(config, "dynamic", {})
	common_lib.valid_key(dynamic, "logging_configuration")
} {
	logging := object.get(config, "logging_configuration", {})
	is_object(logging)
	dynamic := object.get(logging, "dynamic", {})
	common_lib.valid_key(dynamic, "log_destination_config")
} {
	count(destinations(config)) == 0
} {
	entry := destinations(config)[_]
	not is_object(entry)
} {
	entry := destinations(config)[_]
	is_object(entry)
	log_type := object.get(entry, "log_type", null)
	log_type != "ALERT"
	log_type != "FLOW"
	log_type != "TLS"
}
