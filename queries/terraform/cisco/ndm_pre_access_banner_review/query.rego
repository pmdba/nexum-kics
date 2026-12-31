package Cx

import data.generic.common as common_lib

CxPolicy[result] {
	doc := input.document[i]
	resource := doc.resource.iosxe_banner[name]
	banner := banner_status(resource)
	result := {
		"documentId": doc.id,
		"resourceType": "iosxe_banner",
		"resourceName": name,
		"searchKey": sprintf("iosxe_banner[%s].login_banner", [name]),
		"searchLine": common_lib.build_search_line(["resource", "iosxe_banner", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared network-device pre-access notice banner",
		"keyActualValue": sprintf("Cisco IOS XE login-banner value=%s; resource instances=%s. NDM V-202020 approved wording, effective pre-access display, device applicability and deployed state require review.", [banner, instance_status(resource)]),
	}
}

banner_status(resource) = "unknown" {
	value := object.get(resource, "login_banner", null)
	not is_string(value)
} else = "unknown" {
	value := object.get(resource, "login_banner", null)
	is_string(value)
	contains(value, "${")
} else = "empty" {
	value := object.get(resource, "login_banner", null)
	is_string(value)
	trim(value, " \t\r\n") == ""
} else = "literal" {
	value := object.get(resource, "login_banner", null)
	is_string(value)
	not contains(value, "${")
	trim(value, " \t\r\n") != ""
}

instance_status(resource) = "count/for_each not evaluated" {
	has_key(resource, "count")
} else = "count/for_each not evaluated" {
	has_key(resource, "for_each")
} else = "single declaration"

has_key(obj, key) {
	object.keys(obj)[_] == key
}
