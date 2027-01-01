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
	info := manifest_pod_info(manifest)
	container_key := {"containers", "initContainers"}[_]
	containers := object.get(info.spec, container_key, [])
	is_array(containers)
	container := containers[container_index]
	env := object.get(container, "env", [])
	is_array(env)
	env_item := env[env_index]
	is_object(env_item)
	value_from := object.get(env_item, "valueFrom", null)
	is_object(value_from)
	secret_ref := object.get(value_from, "secretKeyRef", null)
	is_object(secret_ref)

	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.%s.%s[%d].env[%d].valueFrom.secretKeyRef", [module, definition_key, container_key, container_index, env_index]),
		"searchLine": common_lib.build_search_line(array.concat(array.concat(array.concat(["playbooks"], path), [module, definition_key]), array.concat(info.path, [container_key, container_index, "env", env_index, "valueFrom", "secretKeyRef"])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review Secret-backed environment-variable use under Kubernetes STIG V-242415",
		"keyActualValue": sprintf("A Secret key reference is declared in a container environment variable; secret name/key=%s; task state=%s. Runtime environment, approval, and task execution are not established.", [secret_ref_status(secret_ref), state_status(config)]),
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
	info := manifest_pod_info(manifest)
	container_key := {"containers", "initContainers"}[_]
	containers := object.get(info.spec, container_key, [])
	is_array(containers)
	container := containers[container_index]
	field_key := {"env", "envFrom"}[_]
	has_key(container, field_key)
	not is_array(container[field_key])

	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.%s.%s[%d].%s", [module, definition_key, container_key, container_index, field_key]),
		"searchLine": common_lib.build_search_line(array.concat(array.concat(array.concat(["playbooks"], path), [module, definition_key]), array.concat(info.path, [container_key, container_index, field_key])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review unresolved container environment declarations for Secret references",
		"keyActualValue": sprintf("Container %s is explicitly declared but is not a statically visible array; Secret references are unknown; task state=%s. This INFO signal is review-only.", [field_key, state_status(config)]),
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
	info := manifest_pod_info(manifest)
	container_key := {"containers", "initContainers"}[_]
	containers := object.get(info.spec, container_key, [])
	is_array(containers)
	container := containers[container_index]
	envs := object.get(container, "env", [])
	is_array(envs)
	env := envs[env_index]
	is_object(env)
	has_key(env, "valueFrom")
	value_from := object.get(env, "valueFrom", null)
	not is_object(value_from)

	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.%s.%s[%d].env[%d].valueFrom", [module, definition_key, container_key, container_index, env_index]),
		"searchLine": common_lib.build_search_line(array.concat(array.concat(array.concat(["playbooks"], path), [module, definition_key]), array.concat(info.path, [container_key, container_index, "env", env_index, "valueFrom"])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review unresolved valueFrom declarations for possible Secret references",
		"keyActualValue": sprintf("valueFrom is explicitly declared but is not a statically visible object; the reference type and Secret identity are unknown; task state=%s.", [state_status(config)]),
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
	info := manifest_pod_info(manifest)
	container_key := {"containers", "initContainers"}[_]
	containers := object.get(info.spec, container_key, [])
	is_array(containers)
	container := containers[container_index]
	env_from := object.get(container, "envFrom", [])
	is_array(env_from)
	env_item := env_from[env_index]
	is_object(env_item)
	secret_ref := object.get(env_item, "secretRef", null)
	is_object(secret_ref)

	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.%s.%s[%d].envFrom[%d].secretRef", [module, definition_key, container_key, container_index, env_index]),
		"searchLine": common_lib.build_search_line(array.concat(array.concat(array.concat(["playbooks"], path), [module, definition_key]), array.concat(info.path, [container_key, container_index, "envFrom", env_index, "secretRef"])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review Secret-backed environment-variable use under Kubernetes STIG V-242415",
		"keyActualValue": sprintf("A Secret reference is declared through envFrom; secret name=%s; task state=%s. Runtime environment, approval, and task execution are not established.", [secret_ref_status(secret_ref), state_status(config)]),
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
	info := manifest_pod_info(manifest)
	container_key := {"containers", "initContainers"}[_]
	containers := object.get(info.spec, container_key, [])
	is_array(containers)
	container := containers[container_index]
	dynamic := object.get(container, "dynamic", {})
	is_object(dynamic)
	dynamic.env

	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.%s.%s[%d].dynamic.env", [module, definition_key, container_key, container_index]),
		"searchLine": common_lib.build_search_line(array.concat(array.concat(array.concat(["playbooks"], path), [module, definition_key]), array.concat(info.path, [container_key, container_index, "dynamic", "env"])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review dynamic environment declarations; Secret references cannot be determined statically",
		"keyActualValue": sprintf("Container environment is dynamic and its Secret references are unknown; task state=%s. This is review-only.", [state_status(config)]),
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
	info := manifest_pod_info(manifest)
	container_key := {"containers", "initContainers"}[_]
	containers := object.get(info.spec, container_key, [])
	is_array(containers)
	container := containers[container_index]
	env := object.get(container, "env", [])
	is_array(env)
	env_item := env[env_index]
	is_object(env_item)
	value_from := object.get(env_item, "valueFrom", null)
	is_object(value_from)
	secret_ref := object.get(value_from, "secretKeyRef", null)
	is_object(secret_ref)

	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.%s[%d].%s[%d].env[%d].valueFrom.secretKeyRef", [module, definition_key, definition_index, container_key, container_index, env_index]),
		"searchLine": common_lib.build_search_line(array.concat(array.concat(array.concat(["playbooks"], path), [module, definition_key, definition_index]), array.concat(info.path, [container_key, container_index, "env", env_index, "valueFrom", "secretKeyRef"])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review Secret-backed environment-variable use under Kubernetes STIG V-242415",
		"keyActualValue": sprintf("A Secret key reference is declared in a container environment variable; secret name/key=%s; task state=%s. Runtime environment, approval, and task execution are not established.", [secret_ref_status(secret_ref), state_status(config)]),
	}
}

manifest_pod_info(manifest) = {"spec": spec, "path": ["spec"]} {
	object.get(manifest, "kind", "") == "Pod"
	spec := object.get(manifest, "spec", {})
	is_object(spec)
} else = {"spec": spec, "path": ["spec", "template", "spec"]} {
	kind := object.get(manifest, "kind", "")
	{"Deployment", "DaemonSet", "StatefulSet", "ReplicaSet", "Job", "ReplicationController"}[kind]
	spec := manifest.spec.template.spec
	is_object(spec)
} else = {"spec": spec, "path": ["spec", "jobTemplate", "spec", "template", "spec"]} {
	object.get(manifest, "kind", "") == "CronJob"
	spec := manifest.spec.jobTemplate.spec.template.spec
	is_object(spec)
}

secret_ref_status(ref) = "unknown" {
	object.get(ref, "name", null) == null
} else = "unknown" {
	value := object.get(ref, "name", "")
	is_string(value)
	contains(value, "${")
} else = "unknown" {
	value := object.get(ref, "name", "")
	is_string(value)
	contains(value, "{{")
} else = value {
	value := object.get(ref, "name", "unknown")
	is_string(value)
	not contains(value, "${")
	not contains(value, "{{")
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
