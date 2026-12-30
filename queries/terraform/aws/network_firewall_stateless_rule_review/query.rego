package Cx

import data.generic.common as common_lib

standard_actions := {"aws:pass", "aws:drop", "aws:forward_to_sfe"}
dynamic_blocks := {"rule_group", "rules_source", "stateless_rules_and_custom_actions", "stateless_rule", "rule_definition"}

CxPolicy[result] {
	doc := input.document[i]
	group := doc.resource.aws_networkfirewall_rule_group[name]
	selected(group)
	item := rules(group)[index]
	is_object(item)
	status := action_status(item)
	review_action(status)
	result := rule_result(doc, name, group, index, item, status)
}

review_action(status) {
	status == "aws:pass"
} {
	status == "unknown"
}

CxPolicy[result] {
	doc := input.document[i]
	group := doc.resource.aws_networkfirewall_rule_group[name]
	selected(group)
	group_needs_review(group)
	result := {
		"documentId": doc.id,
		"resourceType": "aws_networkfirewall_rule_group",
		"resourceName": name,
		"searchKey": sprintf("aws_networkfirewall_rule_group[%s].stateless_configuration", [name]),
		"searchLine": common_lib.build_search_line(["resource", "aws_networkfirewall_rule_group", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review stateless rule actions and stateful inspection",
		"keyActualValue": sprintf("Stateless rule configuration=%s; group type=%s. Review for NIP V-251368; applicability and effective traffic remain unknown.", [configuration_status(group), group_type_status(group)]),
	}
}

selected(group) {
	object.get(group, "type", null) == "STATELESS"
} {
	group_type_status(group) == "unknown"
	is_object(group.rule_group.rules_source.stateless_rules_and_custom_actions)
}

group_type_status(group) = "STATELESS" {
	object.get(group, "type", null) == "STATELESS"
} else = "unknown" {
	object.get(group, "type", null) != "STATEFUL"
}

group_needs_review(group) {
	unknown_rule_configuration(group)
} {
	group_type_status(group) == "unknown"
}

configuration_status(group) = "unknown" {
	unknown_rule_configuration(group)
} else = "statically declared" {
	true
}

rule_result(doc, name, group, index, item, status) = result {
	base := ["resource", "aws_networkfirewall_rule_group", name, "rule_group", "rules_source", "stateless_rules_and_custom_actions", "stateless_rule"]
	path := rule_path(group, base, index)
	result := {
		"documentId": doc.id,
		"resourceType": "aws_networkfirewall_rule_group",
		"resourceName": name,
		"searchKey": sprintf("aws_networkfirewall_rule_group[%s].stateless_rule[%d]", [name, index]),
		"searchLine": common_lib.build_search_line(path, []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review stateless rule actions and stateful inspection",
		"keyActualValue": sprintf("Matching rule action=%s; priority=%v. Review for NIP V-251368; applicability and effective traffic remain unknown.", [status, object.get(item, "priority", "not declared")]),
	}
}

rule_path(group, base, index) = path {
	is_array(group.rule_group.rules_source.stateless_rules_and_custom_actions.stateless_rule)
	path := array.concat(base, [index])
} else = base {
	true
}

rules(group) = [item] {
	item := group.rule_group.rules_source.stateless_rules_and_custom_actions.stateless_rule
	is_object(item)
} else = items {
	items := group.rule_group.rules_source.stateless_rules_and_custom_actions.stateless_rule
	is_array(items)
} else = [] {
	true
}

unknown_rule_configuration(group) {
	count(rules(group)) == 0
} {
	item := rules(group)[_]
	not is_object(item)
} {
	walk(group, [_, node])
	is_object(node)
	dynamic := object.get(node, "dynamic", {})
	is_object(dynamic)
	key := object.keys(dynamic)[_]
	dynamic_blocks[key]
}

action_status(item) = action {
	definition := object.get(item, "rule_definition", null)
	is_object(definition)
	actions := object.get(definition, "actions", null)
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
