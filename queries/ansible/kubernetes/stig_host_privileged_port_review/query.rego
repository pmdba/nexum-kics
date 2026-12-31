package Cx

import data.generic.ansible as ansible_lib
import data.generic.common as common_lib

system_namespaces := {"kube-system", "kube-node-lease", "kube-public"}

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
	namespace := object.get(object.get(manifest, "metadata", {}), "namespace", object.get(config, "namespace", null))
	not is_system_namespace(namespace)
	container_key := {"containers", "initContainers"}[_]
	containers := object.get(info.spec, container_key, [])
	is_array(containers)
	container := containers[container_index]
	ports := object.get(container, "ports", [])
	is_array(ports)
	port := ports[port_index]
	has_key(port, "hostPort")
	host_port := object.get(port, "hostPort", null)
	host_port_needs_review(host_port)

	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.%s.%s[%d].ports[%d].hostPort", [module, definition_key, container_key, container_index, port_index]),
		"searchLine": common_lib.build_search_line(array.concat(array.concat(array.concat(["playbooks"], path), [module, definition_key]), array.concat(info.path, [container_key, container_index, "ports", port_index, "hostPort"])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review user-Pod applicability and any declared hostPort below 1024; this INFO signal is not a compliance determination",
		"keyActualValue": sprintf("kind=%s; hostPort=%s; namespace=%s; task state=%s. The source defines privileged ports as below 1024; user-Pod scope, task execution, and runtime binding are not established.", [object.get(manifest, "kind", "unknown"), host_port_status(host_port), namespace_status(namespace), state_status(config)]),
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
	namespace := object.get(object.get(manifest, "metadata", {}), "namespace", object.get(config, "namespace", null))
	not is_system_namespace(namespace)
	container_key := {"containers", "initContainers"}[_]
	containers := object.get(info.spec, container_key, [])
	is_array(containers)
	container := containers[container_index]
	ports := object.get(container, "ports", [])
	is_array(ports)
	port := ports[port_index]
	has_key(port, "hostPort")
	host_port := object.get(port, "hostPort", null)
	host_port_needs_review(host_port)

	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.%s[%d].%s[%d].ports[%d].hostPort", [module, definition_key, definition_index, container_key, container_index, port_index]),
		"searchLine": common_lib.build_search_line(array.concat(array.concat(array.concat(["playbooks"], path), [module, definition_key, definition_index]), array.concat(info.path, [container_key, container_index, "ports", port_index, "hostPort"])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review user-Pod applicability and any declared hostPort below 1024; this INFO signal is not a compliance determination",
		"keyActualValue": sprintf("kind=%s; hostPort=%s; namespace=%s; task state=%s. The source defines privileged ports as below 1024; user-Pod scope, task execution, and runtime binding are not established.", [object.get(manifest, "kind", "unknown"), host_port_status(host_port), namespace_status(namespace), state_status(config)]),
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

host_port_needs_review(value) {
	is_number(value)
	value > 0
	value < 1024
} {
	not is_number(value)
} {
	value < 0
}

host_port_status(value) = "unknown" {
	not is_number(value)
} else = "unknown" {
	value <= 0
} else = "unknown" {
	value >= 1024
} else = sprintf("%v (below 1024)", [value]) {
	value > 0
	value < 1024
}

namespace_status(namespace) = "unknown" {
	namespace == null
} else = "unknown" {
	not is_string(namespace)
} else = "unknown" {
	namespace == ""
} else = "unknown" {
	contains(namespace, "${")
} else = "unknown" {
	contains(namespace, "{{")
} else = "unknown" {
	contains(namespace, "{%")
} else = namespace {
	is_string(namespace)
	namespace != ""
	not contains(namespace, "${")
	not contains(namespace, "{{")
	not contains(namespace, "{%")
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

is_system_namespace(namespace) {
	system_namespaces[namespace]
}

has_key(obj, key) {
	is_object(obj)
	object.keys(obj)[_] == key
}
