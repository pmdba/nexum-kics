package Cx

import data.generic.ansible as ansible_lib
import data.generic.common as common_lib

modules := {"azure.azcollection.azure_rm_firewallpolicyrulecollectiongroup", "azure_rm_firewallpolicyrulecollectiongroup"}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := modules[_]
	config := task[module]
	object.get(config, "state", "present") != "absent"
	collections := object.get(config, "rule_collections", [])
	is_array(collections)
	collection := collections[index]
	is_object(collection)
	object.get(collection, "rule_collection_type", null) == "filter"
	action := action_status(collection)
	action != "deny"
	action != "dnat"
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.rule_collections[%d]", [task_key(task, module), index]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module, "rule_collections", index])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review Azure Firewall Policy Allow collections against deny-by-default policy",
		"keyActualValue": sprintf("Azure Firewall Policy filter collection action=%s; task state=%s. NIP V-251368 applicability, complete policy and effective traffic require review.", [action, state_status(config)]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := modules[_]
	config := task[module]
	object.get(config, "state", "present") != "absent"
	collections := object.get(config, "rule_collections", null)
	not is_array(collections)
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.rule_collections", [task_key(task, module)]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module, "rule_collections"])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review Azure Firewall Policy Allow collections against deny-by-default policy",
		"keyActualValue": sprintf("Azure Firewall Policy rule collections are unresolved; task state=%s. NIP V-251368 applicability and effective policy require review.", [state_status(config)]),
	}
}

task_key(task, module) = key {
	name := object.get(task, "name", "")
	is_string(name)
	name != ""
	key := sprintf("name={{%s}}.{{%s}}", [name, module])
} else = key {
	key := sprintf("{{%s}}", [module])
}

action_status(collection) = "unknown" {
	not is_string(object.get(collection, "action", null))
} else = "unknown" {
	contains(collection.action, "{{")
} else = "unknown" {
	contains(collection.action, "{%")
} else = action {
	action := lower(collection.action)
	action == "allow"
} else = "deny" {
	lower(object.get(collection, "action", "")) == "deny"
} else = "dnat" {
	lower(object.get(collection, "action", "")) == "dnat"
} else = "unknown" {
	true
}

state_status(config) = state {
	state := object.get(config, "state", "present (default)")
	is_string(state)
	not contains(state, "{{")
	not contains(state, "{%")
} else = "unknown" {
	true
}
