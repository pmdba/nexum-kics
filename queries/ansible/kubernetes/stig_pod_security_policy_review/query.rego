package Cx

import data.generic.ansible as ansible_lib
import data.generic.common as common_lib

k8s_modules := {"k8s", "kubernetes.core.k8s"}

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
	object.get(manifest, "kind", "") == "PodSecurityPolicy"
	spec := object.get(manifest, "spec", {})

	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.%s.spec", [module, definition_key]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module, definition_key, "spec"])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review legacy PodSecurityPolicy fields against V-242437 and confirm cluster-version applicability",
		"keyActualValue": sprintf("PodSecurityPolicy apiVersion=%s; runAsUser=%s; supplementalGroups=%s; fsGroup=%s; task state=%s. This INFO observation does not establish API availability, task execution, admission enforcement, or compliance.", [
			object.get(manifest, "apiVersion", "unknown"),
			field_status(spec, "runAsUser"),
			field_status(spec, "supplementalGroups"),
			field_status(spec, "fsGroup"),
			state_status(config),
		]),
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
	manifest := definitions[index]
	is_object(manifest)
	object.get(manifest, "kind", "") == "PodSecurityPolicy"
	spec := object.get(manifest, "spec", {})

	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.%s[%d].spec", [module, definition_key, index]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module, definition_key, index, "spec"])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review legacy PodSecurityPolicy fields against V-242437 and confirm cluster-version applicability",
		"keyActualValue": sprintf("PodSecurityPolicy apiVersion=%s; runAsUser=%s; supplementalGroups=%s; fsGroup=%s; task state=%s. This INFO observation does not establish API availability, task execution, admission enforcement, or compliance.", [
			object.get(manifest, "apiVersion", "unknown"),
			field_status(spec, "runAsUser"),
			field_status(spec, "supplementalGroups"),
			field_status(spec, "fsGroup"),
			state_status(config),
		]),
	}
}

field_status(spec, key) = "unknown (missing)" {
	not has_key(spec, key)
} else = "unknown (null or non-object)" {
	value := object.get(spec, key, null)
	value == null
} else = "unknown (expression or dynamic value)" {
	value := object.get(spec, key, null)
	contains_template(value)
} else = value {
	value := object.get(spec, key, null)
	not contains_template(value)
	value != null
}

contains_template(value) {
	is_string(value)
	contains(value, "${")
} {
	is_string(value)
	contains(value, "{{")
} {
	is_string(value)
	contains(value, "{%")
} {
	is_object(value)
	dynamic := object.get(value, "dynamic", {})
	is_object(dynamic)
	count(object.keys(dynamic)) > 0
} {
	walk(value, [_, nested])
	is_string(nested)
	contains_template_string(nested)
}

contains_template_string(value) {
	contains(value, "${")
} {
	contains(value, "{{")
} {
	contains(value, "{%")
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
