package Cx

import data.generic.common as common_lib

CxPolicy[result] {
	doc := input.document[i]
	resource := doc.resource["iosxe_aaa_authentication"][name]
	result := {
		"documentId": doc.id,
		"resourceType": "iosxe_aaa_authentication",
		"resourceName": name,
		"searchKey": sprintf("iosxe_aaa_authentication[%s].Primary authentication method review", [name]),
		"searchLine": common_lib.build_search_line(["resource", "iosxe_aaa_authentication", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared primary authentication method-list group references",
		"keyActualValue": sprintf("Login method lists=%s; primary method fields=%v. NDM V-202132 declaration review only; server-group membership, configured device-management line use, authentication success, actual server count and boundary-device applicability require external evidence. Terraform expressions and dynamic blocks are not evaluated.", [
			login_collection_status(resource),
			login_methods(resource),
		]),
	}
}

login_collection_status(resource) = status {
	not has_key(resource, "logins")
	status := "not declared"
} else = status {
	value := resource["logins"]
	is_array(value)
	status := sprintf("%d literal entries", [count(value)])
} else = "unknown (null, expression or unsupported collection shape)" {
	has_key(resource, "logins")
}

login_methods(resource) = methods {
	logins := resource["logins"]
	is_array(logins)
	methods := [login_method(login) | login := logins[_]]
} else = "unknown" {
	login_collection_status(resource) == "unknown (null, expression or unsupported collection shape)"
} else = "not declared" {
	login_collection_status(resource) == "not declared"
}

login_method(login) = status {
	is_object(login)
	status := sprintf("a1_group=%s; a1_local=%s; a1_none=%s", [
		field_status(login, "a1_group"),
		field_status(login, "a1_local"),
		field_status(login, "a1_none"),
	])
} else = "unknown login entry" {
	not is_object(login)
}

field_status(obj, key) = status {
	has_key(obj, key)
	value := obj[key]
	is_string(value)
	not is_template(value)
	status := sprintf("declared %s", [value])
} else = status {
	has_key(obj, key)
	value := obj[key]
	is_boolean(value)
	status := sprintf("declared %v", [value])
} else = "unknown" {
	has_key(obj, key)
} else = "not declared"

has_key(obj, key) {
	is_object(obj)
	object.keys(obj)[_] == key
}

is_template(value) {
	contains(value, "{{")
} else {
	contains(value, "${")
}
