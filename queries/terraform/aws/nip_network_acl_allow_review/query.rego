package Cx

import data.generic.common as common_lib

CxPolicy[result] {
	doc := input.document[i]
	rule := doc.resource.aws_network_acl_rule[name]
	action := action_status(object.get(rule, "rule_action", null))
	action != "deny"
	result := {
		"documentId": doc.id,
		"resourceType": "aws_network_acl_rule",
		"resourceName": name,
		"searchKey": sprintf("aws_network_acl_rule[%s]", [name]),
		"searchLine": common_lib.build_search_line(["resource", "aws_network_acl_rule", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared allow rules against deny-by-default policy",
		"keyActualValue": sprintf("AWS network ACL rule action=%s; direction=%s; protocol=%s. NIP V-251368 applicability, complete policy and effective traffic require review.", [action, direction_status(rule), protocol_status(rule)]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	acl := doc.resource.aws_network_acl[name]
	direction := ["ingress", "egress"][_]
	rule := inline_rules(acl, direction)[index]
	action := inline_action_status(rule)
	action != "deny"
	result := {
		"documentId": doc.id,
		"resourceType": "aws_network_acl",
		"resourceName": name,
		"searchKey": sprintf("aws_network_acl[%s].%s[%d]", [name, direction, index]),
		"searchLine": common_lib.build_search_line(inline_search_path(acl, name, direction, index), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared allow rules against deny-by-default policy",
		"keyActualValue": sprintf("AWS inline network ACL rule action=%s; direction=%s; protocol=%s. NIP V-251368 applicability, complete policy and effective traffic require review.", [action, direction, inline_protocol_status(rule)]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	acl := doc.resource.aws_network_acl[name]
	direction := ["ingress", "egress"][_]
	value := object.get(acl, direction, null)
	value != null
	not is_array(value)
	not is_object(value)
	result := {
		"documentId": doc.id,
		"resourceType": "aws_network_acl",
		"resourceName": name,
		"searchKey": sprintf("aws_network_acl[%s].%s", [name, direction]),
		"searchLine": common_lib.build_search_line(["resource", "aws_network_acl", name, direction], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared allow rules against deny-by-default policy",
		"keyActualValue": sprintf("AWS inline network ACL %s rules are unresolved. NIP V-251368 applicability and effective policy require review.", [direction]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	acl := doc.resource.aws_network_acl[name]
	direction := ["ingress", "egress"][_]
	common_lib.valid_key(object.get(acl, "dynamic", {}), direction)
	result := {
		"documentId": doc.id,
		"resourceType": "aws_network_acl",
		"resourceName": name,
		"searchKey": sprintf("aws_network_acl[%s].dynamic.%s", [name, direction]),
		"searchLine": common_lib.build_search_line(["resource", "aws_network_acl", name, "dynamic", direction], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared allow rules against deny-by-default policy",
		"keyActualValue": sprintf("AWS inline network ACL %s rules are dynamic and unresolved. NIP V-251368 applicability and effective policy require review.", [direction]),
	}
}

inline_rules(acl, direction) = [value] {
	value := object.get(acl, direction, null)
	is_object(value)
} else = value {
	value := object.get(acl, direction, null)
	is_array(value)
} else = [] {
	true
}

inline_search_path(acl, name, direction, index) = path {
	is_object(object.get(acl, direction, null))
	path := ["resource", "aws_network_acl", name, direction]
} else = path {
	path := ["resource", "aws_network_acl", name, direction, index]
}

inline_action_status(rule) = action {
	is_object(rule)
	action := action_status(object.get(rule, "action", null))
} else = "unknown" {
	true
}

inline_protocol_status(rule) = protocol {
	is_object(rule)
	protocol := protocol_status(rule)
} else = "unknown" {
	true
}

action_status(value) = "unknown" {
	not is_string(value)
} else = "unknown" {
	contains(value, "${")
} else = "unknown" {
	contains(value, "{{")
} else = action {
	action := lower(value)
	action == "allow"
} else = "deny" {
	lower(value) == "deny"
} else = "unknown" {
	true
}

direction_status(rule) = "outbound" {
	object.get(rule, "egress", false) == true
} else = "inbound" {
	object.get(rule, "egress", false) == false
} else = "unknown" {
	true
}

protocol_status(rule) = "unknown" {
	not is_string(object.get(rule, "protocol", null))
} else = "unknown" {
	value := object.get(rule, "protocol", null)
	contains(value, "${")
} else = "unknown" {
	value := object.get(rule, "protocol", null)
	contains(value, "{{")
} else = protocol {
	protocol := rule.protocol
}
