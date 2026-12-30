package Cx

import data.generic.ansible as ansible_lib
import data.generic.common as common_lib

modules := {"community.aws.networkfirewall_policy", "networkfirewall_policy"}
standard_actions := {"aws:pass", "aws:drop", "aws:forward_to_sfe"}

CxPolicy[result] {
	doc := input.document[i]
	id := doc.id
	task := ansible_lib.tasks[id][_]
	walk(doc.playbooks, [path, task])
	module := modules[_]
	policy := task[module]
	object.get(policy, "state", "present") != "absent"
	packet := action_status(policy, "stateless_default_actions")
	fragment := action_status(policy, "stateless_fragment_default_actions")
	review_needed(policy, packet, fragment)
	result := {
		"documentId": id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": search_key(task, module),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review default traffic handling and stateful inspection",
		"keyActualValue": sprintf("Unmatched packets=%s; unmatched UDP fragments=%s; task state=%v. Other IDPS controls may apply.", [packet, fragment, object.get(policy, "state", "present")]),
	}
}

search_key(task, module) = key {
	name := object.get(task, "name", "")
	is_string(name)
	name != ""
	key := sprintf("name={{%s}}.{{%s}}", [name, module])
} else = key {
	key := sprintf("{{%s}}", [module])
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
	object.get(policy, "state", "present") != "present"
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
