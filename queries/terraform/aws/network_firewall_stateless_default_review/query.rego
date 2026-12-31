package Cx

import data.generic.common as common_lib

standard_actions := {"aws:pass", "aws:drop", "aws:forward_to_sfe"}

CxPolicy[result] {
	doc := input.document[i]
	policy := doc.resource.aws_networkfirewall_firewall_policy[name]
	config := object.get(policy, "firewall_policy", null)
	packet := action_status(config, "stateless_default_actions")
	fragment := action_status(config, "stateless_fragment_default_actions")
	review_needed(policy, packet, fragment)
	result := {
		"documentId": doc.id,
		"resourceType": "aws_networkfirewall_firewall_policy",
		"resourceName": name,
		"searchKey": sprintf("aws_networkfirewall_firewall_policy[%s]", [name]),
		"searchLine": common_lib.build_search_line(["resource", "aws_networkfirewall_firewall_policy", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review default traffic handling and stateful inspection",
		"keyActualValue": sprintf("Unmatched packets=%s; unmatched UDP fragments=%s; dynamic policy=%s. Review AWS Network Firewall actions for NIP V-251368; this signal does not establish enclave applicability or effective traffic.", [packet, fragment, dynamic_status(policy)]),
	}
}

review_needed(policy, packet, fragment) {
	packet == "aws:pass"
} {
	fragment == "aws:pass"
} {
	packet == "unknown"
} {
	fragment == "unknown"
} {
	dynamic_status(policy) == "unresolved"
}

dynamic_status(policy) = "unresolved" {
	dynamic := object.get(policy, "dynamic", {})
	common_lib.valid_key(dynamic, "firewall_policy")
} else = "not detected" {
	true
}

action_status(config, key) = action {
	is_object(config)
	actions := object.get(config, key, null)
	is_array(actions)
	not unresolved(actions)
	matches := {value | value := actions[_]; standard_actions[value]}
	count(matches) == 1
	action := matches[_]
} else = "unknown" {
	true
}

unresolved(actions) {
	value := actions[_]
	not is_string(value)
} {
	value := actions[_]
	is_string(value)
	contains(value, "${")
} {
	value := actions[_]
	is_string(value)
	contains(value, "{{")
} {
	value := actions[_]
	is_string(value)
	contains(value, "{%")
} {
	value := actions[_]
	is_string(value)
	contains(value, "{#")
}
