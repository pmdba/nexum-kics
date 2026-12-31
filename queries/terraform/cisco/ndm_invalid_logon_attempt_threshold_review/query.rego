package Cx

import data.generic.common as common_lib

CxPolicy[result] {
	doc := input.document[i]
	resource := doc.resource["iosxe_aaa"][name]
	result := {
		"documentId": doc.id,
		"resourceType": "iosxe_aaa",
		"resourceName": name,
		"searchKey": sprintf("iosxe_aaa[%s].Invalid logon attempt threshold review", [name]),
		"searchLine": common_lib.build_search_line(["resource", "iosxe_aaa", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review the declared local authentication failed-attempt threshold",
		"keyActualValue": sprintf("local_authentication_max_fail_attempts=%s. NDM V-202019 declaration review only; the schema exposes no 15-minute lockout-duration setting, and this result does not establish a time window, effective lockout behavior, device applicability or deployed state. Terraform expressions and dynamic blocks are not evaluated.", [
			threshold_status(resource),
		]),
	}
}

threshold_status(resource) = status {
	has_key(resource, "local_authentication_max_fail_attempts")
	value := resource["local_authentication_max_fail_attempts"]
	is_number(value)
	status := sprintf("declared %v", [value])
} else = "unknown" {
	has_key(resource, "local_authentication_max_fail_attempts")
} else = "not declared"

has_key(obj, key) {
	is_object(obj)
	object.keys(obj)[_] == key
}
