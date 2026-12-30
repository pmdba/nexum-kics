package Cx

import data.generic.common as common_lib

CxPolicy[result] {
	doc := input.document[i]
	log := doc.resource.oci_logging_log[name]
	source := log.configuration.source
	source.service == "flowlogs"
	status := enabled_status(log)
	result := {
		"documentId": doc.id,
		"resourceType": "oci_logging_log",
		"resourceName": name,
		"searchKey": sprintf("oci_logging_log[%s]", [name]),
		"searchLine": common_lib.build_search_line(["resource", "oci_logging_log", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review whether this flow log is covered by monitoring",
		"keyActualValue": sprintf("%s; category=%v; resource=%v. Other monitoring may exist.", [status, object.get(source, "category", "not declared"), object.get(source, "resource", "not declared")]),
	}
}

enabled_status(log) = "Flow log is explicitly disabled" {
	object.get(log, "is_enabled", null) == false
} else = "Flow log enabled state is not declared; effective state is unknown" {
	not has_enabled(log)
} else = "Flow log enabled state is unresolved" {
	value := object.get(log, "is_enabled", null)
	value != true
	value != false
}

has_enabled(log) {
	object.keys(log)[_] == "is_enabled"
}
