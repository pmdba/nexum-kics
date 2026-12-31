package Cx

import data.generic.common as common_lib

CxPolicy[result] {
	doc := input.document[i]
	resource := doc.resource.iosxe_username[name]
	result := {
		"documentId": doc.id,
		"resourceType": "iosxe_username",
		"resourceName": name,
		"searchKey": sprintf("iosxe_username[%s].privilege", [name]),
		"searchLine": common_lib.build_search_line(["resource", "iosxe_username", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared network-device user authorization",
		"keyActualValue": sprintf("Cisco IOS XE username privilege=%s; resource instances=%s. NDM V-202017 role appropriateness, command authorization, AAA delegation and device applicability require review.", [privilege_status(resource), instance_status(resource)]),
	}
}

privilege_status(resource) = status {
	value := object.get(resource, "privilege", null)
	is_number(value)
	status := sprintf("level %v", [value])
} else = "unknown" {
	true
}

instance_status(resource) = "count/for_each not evaluated" {
	has_key(resource, "count")
} else = "count/for_each not evaluated" {
	has_key(resource, "for_each")
} else = "single declaration"

has_key(obj, key) {
	object.keys(obj)[_] == key
}
