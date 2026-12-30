package Cx

import data.generic.common as common_lib

CxPolicy[result] {
	doc := input.document[i]
	rule := doc.resource.aws_network_acl_rule[name]
	action := action_status(rule)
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

action_status(rule) = "unknown" {
	not is_string(object.get(rule, "rule_action", null))
} else = "unknown" {
	value := object.get(rule, "rule_action", null)
	contains(value, "${")
} else = "unknown" {
	value := object.get(rule, "rule_action", null)
	contains(value, "{{")
} else = action {
	action := lower(rule.rule_action)
	action == "allow"
} else = "deny" {
	lower(object.get(rule, "rule_action", "")) == "deny"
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
