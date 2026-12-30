package Cx

import data.generic.common as common_lib

CxPolicy[result] {
	doc := input.document[i]
	endpoint := doc.resource.google_cloud_ids_endpoint[name]
	review_needed(endpoint)
	result := {
		"documentId": doc.id,
		"resourceType": "google_cloud_ids_endpoint",
		"resourceName": name,
		"searchKey": sprintf("google_cloud_ids_endpoint[%s]", [name]),
		"searchLine": common_lib.build_search_line(["resource", "google_cloud_ids_endpoint", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review IDS alert filtering and applicability",
		"keyActualValue": sprintf("Minimum alert severity=%s; threat exceptions=%s. Effective monitoring and prevention require review.", [severity_status(endpoint), exceptions_status(endpoint)]),
	}
}

severity_status(endpoint) = "not declared" {
	object.get(endpoint, "severity", null) == null
} else = value {
	value := object.get(endpoint, "severity", null)
	{"INFORMATIONAL", "LOW", "MEDIUM", "HIGH", "CRITICAL"}[value]
} else = "unknown" {
	true
}

known_exception(value) {
	is_string(value)
	value != ""
	not contains(value, "${")
	not contains(value, "{{")
	not contains(value, "{%")
	not contains(value, "{#")
}

unknown_exception(values) {
	value := values[_]
	not known_exception(value)
}

declared_exception(values) {
	value := values[_]
	known_exception(value)
}

exceptions_status(endpoint) = "not declared" {
	object.get(endpoint, "threat_exceptions", null) == null
} else = "unknown" {
	values := endpoint.threat_exceptions
	not is_array(values)
} else = "declared and unknown" {
	unknown_exception(endpoint.threat_exceptions)
	declared_exception(endpoint.threat_exceptions)
} else = "unknown" {
	unknown_exception(endpoint.threat_exceptions)
} else = "none declared" {
	count(endpoint.threat_exceptions) == 0
} else = "declared" {
	count(endpoint.threat_exceptions) > 0
}

review_needed(endpoint) {
	severity_status(endpoint) != "INFORMATIONAL"
} {
	exceptions_status(endpoint) != "none declared"
}
