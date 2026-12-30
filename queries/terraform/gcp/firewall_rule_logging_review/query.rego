package Cx

import data.generic.common as common_lib

CxPolicy[result] {
	doc := input.document[i]
	rule := doc.resource.google_compute_firewall[name]
	object.get(rule, "disabled", false) != true
	status := logging_status(rule)
	result := {
		"documentId": doc.id,
		"resourceType": "google_compute_firewall",
		"resourceName": name,
		"searchKey": sprintf("google_compute_firewall[%s]", [name]),
		"searchLine": common_lib.build_search_line(["resource", "google_compute_firewall", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review whether this firewall rule is covered by monitoring",
		"keyActualValue": sprintf("%s; direction=%v; disabled=%v. Other monitoring may exist.", [status, object.get(rule, "direction", "INGRESS"), object.get(rule, "disabled", false)]),
	}
}

logging_status(rule) = "Logging configuration is unresolved" {
	dynamic := object.get(rule, "dynamic", {})
	common_lib.valid_key(dynamic, "log_config")
} else = "Logging configuration is unresolved" {
	common_lib.valid_key(rule, "log_config")
	object.get(rule, "enable_logging", true) != true
} else = "Logging configuration is unresolved" {
	common_lib.valid_key(rule, "log_config")
	not is_object(rule.log_config)
} else = "Logging is explicitly disabled" {
	not common_lib.valid_key(rule, "log_config")
	object.get(rule, "enable_logging", "missing") == false
} else = "Logging is not declared; effective state is unknown" {
	not common_lib.valid_key(rule, "log_config")
	object.get(rule, "enable_logging", "missing") == "missing"
} else = "Logging configuration is unresolved" {
	not common_lib.valid_key(rule, "log_config")
	value := object.get(rule, "enable_logging", "missing")
	value != true
	value != false
	value != "missing"
}
