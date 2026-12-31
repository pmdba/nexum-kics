package Cx

import data.generic.ansible as ansible_lib
import data.generic.common as common_lib

k8s_modules := {"k8s", "kubernetes.core.k8s"}
read_verbs := {"get", "list", "watch", "*"}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := k8s_modules[_]
	config := task[module]
	object.get(config, "state", "present") != "absent"
	definition_key := {"resource_definition", "definition", "inline"}[_]
	manifest := config[definition_key]
	is_object(manifest)
	kind := object.get(manifest, "kind", "")
	{"Role", "ClusterRole"}[kind]
	rules := object.get(manifest, "rules", null)
	is_array(rules)
	rule := rules[rule_index]
	status := grant_status(rule)

	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.%s.rules[%d]", [module, definition_key, rule_index]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module, definition_key, "rules", rule_index])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared Role/ClusterRole Secret read permissions, bindings, and documented need-to-know; this INFO signal is not an authorization finding",
		"keyActualValue": sprintf("kind=%s; Secret read rule status=%s; task state=%s. Bindings, effective access, organizational justification, and task execution are not evaluated.", [kind, status, state_status(config)]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := k8s_modules[_]
	config := task[module]
	object.get(config, "state", "present") != "absent"
	definition_key := {"resource_definition", "definition", "inline"}[_]
	definitions := config[definition_key]
	is_array(definitions)
	manifest := definitions[definition_index]
	is_object(manifest)
	kind := object.get(manifest, "kind", "")
	{"Role", "ClusterRole"}[kind]
	rules := object.get(manifest, "rules", null)
	is_array(rules)
	rule := rules[rule_index]
	status := grant_status(rule)

	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.%s[%d].rules[%d]", [module, definition_key, definition_index, rule_index]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module, definition_key, definition_index, "rules", rule_index])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared Role/ClusterRole Secret read permissions, bindings, and documented need-to-know; this INFO signal is not an authorization finding",
		"keyActualValue": sprintf("kind=%s; Secret read rule status=%s; task state=%s. Bindings, effective access, organizational justification, and task execution are not evaluated.", [kind, status, state_status(config)]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := k8s_modules[_]
	config := task[module]
	object.get(config, "state", "present") != "absent"
	definition_key := {"resource_definition", "definition", "inline"}[_]
	manifest := config[definition_key]
	is_object(manifest)
	kind := object.get(manifest, "kind", "")
	{"Role", "ClusterRole"}[kind]
	dynamic := object.get(manifest, "dynamic", {})
	is_object(dynamic)
	dynamic.rules

	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.%s.dynamic.rules", [module, definition_key]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module, definition_key, "dynamic", "rules"])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review dynamic Role/ClusterRole rules for Secret read permissions",
		"keyActualValue": sprintf("kind=%s; Role rule values are dynamic and unknown; task state=%s. Bindings and effective authorization are not evaluated.", [kind, state_status(config)]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := k8s_modules[_]
	config := task[module]
	object.get(config, "state", "present") != "absent"
	definition_key := {"resource_definition", "definition", "inline"}[_]
	manifest := config[definition_key]
	is_object(manifest)
	kind := object.get(manifest, "kind", "")
	{"Role", "ClusterRole"}[kind]
	has_key(manifest, "rules")
	rules := object.get(manifest, "rules", null)
	not is_array(rules)
	not is_object(rules)

	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.%s.rules", [module, definition_key]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module, definition_key, "rules"])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review unresolved Role/ClusterRole rules for Secret read permissions",
		"keyActualValue": sprintf("kind=%s; rules are unknown because the declared value is not a statically visible object or array; task state=%s. Bindings and effective authorization are not evaluated.", [kind, state_status(config)]),
	}
}

grant_status(rule) = "declared Secret read verb" {
	is_object(rule)
	resources := object.get(rule, "resources", [])
	verbs := object.get(rule, "verbs", [])
	secret_resource(resources)
	read_verb(verbs)
} else = "unknown (resource set)" {
	is_object(rule)
	verbs := object.get(rule, "verbs", [])
	read_verb(verbs)
	resources := object.get(rule, "resources", null)
	not is_array(resources)
} else = "unknown (verb set)" {
	is_object(rule)
	resources := object.get(rule, "resources", [])
	secret_resource(resources)
	verbs := object.get(rule, "verbs", null)
	not is_array(verbs)
} else = "unknown (dynamic rule)" {
	is_object(rule)
	dynamic := object.get(rule, "dynamic", {})
	is_object(dynamic)
	count(object.keys(dynamic)) > 0
}

secret_resource(resources) {
	is_array(resources)
	resources[_] == "secrets"
} {
	is_array(resources)
	resources[_] == "*"
}

read_verb(verbs) {
	is_array(verbs)
	verbs[_] == read_verbs[_]
}

state_status(config) = "default present" {
	not has_key(config, "state")
} else = "unknown" {
	state := object.get(config, "state", null)
	not is_string(state)
} else = "unknown" {
	state := object.get(config, "state", "")
	contains(state, "{{")
} else = "unknown" {
	state := object.get(config, "state", "")
	contains(state, "${")
} else = state {
	state := object.get(config, "state", "present")
	is_string(state)
	not contains(state, "{{")
	not contains(state, "${")
}

has_key(obj, key) {
	is_object(obj)
	object.keys(obj)[_] == key
}
