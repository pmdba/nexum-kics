package Cx

import data.generic.common as common_lib

system_namespaces := {"kube-system", "kube-node-lease", "kube-public"}

CxPolicy[result] {
	doc := input.document[i]
	resource := doc.resource.kubernetes_manifest[name]
	manifest := object.get(resource, "manifest", null)
	is_object(manifest)
	info := manifest_pod_info(manifest)
	namespace := object.get(object.get(manifest, "metadata", {}), "namespace", null)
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
		"resourceType": "kubernetes_manifest",
		"resourceName": name,
		"searchKey": sprintf("kubernetes_manifest[%s].manifest.%s[%d].ports[%d].hostPort", [name, container_key, container_index, port_index]),
		"searchLine": common_lib.build_search_line(array.concat(["resource", "kubernetes_manifest", name, "manifest"], array.concat(info.path, [container_key, container_index, "ports", port_index, "hostPort"])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review user-Pod applicability and any declared hostPort below 1024; this INFO signal is not a compliance determination",
		"keyActualValue": sprintf("hostPort=%s; namespace=%s. The source defines privileged ports as below 1024; user-Pod scope and runtime binding are not established.", [host_port_status(host_port), namespace_status(namespace)]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	resource := doc.resource.kubernetes_manifest[name]
	manifest := object.get(resource, "manifest", null)
	is_object(manifest)
	info := manifest_pod_info(manifest)
	namespace := object.get(object.get(manifest, "metadata", {}), "namespace", null)
	not is_system_namespace(namespace)
	container_key := {"containers", "initContainers"}[_]
	containers := object.get(info.spec, container_key, [])
	is_array(containers)
	container := containers[container_index]
	dynamic := object.get(container, "dynamic", {})
	is_object(dynamic)
	dynamic.port

	result := {
		"documentId": doc.id,
		"resourceType": "kubernetes_manifest",
		"resourceName": name,
		"searchKey": sprintf("kubernetes_manifest[%s].manifest.%s[%d].dynamic.port", [name, container_key, container_index]),
		"searchLine": common_lib.build_search_line(array.concat(["resource", "kubernetes_manifest", name, "manifest"], array.concat(info.path, [container_key, container_index, "dynamic", "port"])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review the dynamic hostPort declaration; its evaluated port is unknown",
		"keyActualValue": sprintf("hostPort=unknown (dynamic port block); namespace=%s. User-Pod scope and runtime binding are not established.", [namespace_status(namespace)]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	resource := doc.resource.kubernetes_pod[name]
	spec := object.get(resource, "spec", {})
	namespace := object.get(object.get(resource, "metadata", {}), "namespace", null)
	not is_system_namespace(namespace)
	container := object.get(spec, "container", null)
	is_object(container)
	port := object.get(container, "port", null)
	is_object(port)
	has_key(port, "host_port")
	host_port := object.get(port, "host_port", null)
	host_port_needs_review(host_port)

	result := {
		"documentId": doc.id,
		"resourceType": "kubernetes_pod",
		"resourceName": name,
		"searchKey": sprintf("kubernetes_pod[%s].spec.container.port.host_port", [name]),
		"searchLine": common_lib.build_search_line(["resource", "kubernetes_pod", name, "spec", "container", "port", "host_port"], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review user-Pod applicability and any declared hostPort below 1024; this INFO signal is not a compliance determination",
		"keyActualValue": sprintf("hostPort=%s; namespace=%s. The source defines privileged ports as below 1024; user-Pod scope and runtime binding are not established.", [host_port_status(host_port), namespace_status(namespace)]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	resource := doc.resource.kubernetes_pod[name]
	spec := object.get(resource, "spec", {})
	namespace := object.get(object.get(resource, "metadata", {}), "namespace", null)
	not is_system_namespace(namespace)
	containers := object.get(spec, "container", [])
	is_array(containers)
	container := containers[container_index]
	ports := object.get(container, "port", [])
	is_array(ports)
	port := ports[port_index]
	has_key(port, "host_port")
	host_port := object.get(port, "host_port", null)
	host_port_needs_review(host_port)

	result := {
		"documentId": doc.id,
		"resourceType": "kubernetes_pod",
		"resourceName": name,
		"searchKey": sprintf("kubernetes_pod[%s].spec.container[%d].port[%d].host_port", [name, container_index, port_index]),
		"searchLine": common_lib.build_search_line(["resource", "kubernetes_pod", name, "spec", "container", container_index, "port", port_index, "host_port"], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review user-Pod applicability and any declared hostPort below 1024; this INFO signal is not a compliance determination",
		"keyActualValue": sprintf("hostPort=%s; namespace=%s. The source defines privileged ports as below 1024; user-Pod scope and runtime binding are not established.", [host_port_status(host_port), namespace_status(namespace)]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	resource := doc.resource.kubernetes_pod[name]
	spec := object.get(resource, "spec", {})
	namespace := object.get(object.get(resource, "metadata", {}), "namespace", null)
	not is_system_namespace(namespace)
	container := object.get(spec, "container", null)
	is_object(container)
	dynamic := object.get(container, "dynamic", {})
	is_object(dynamic)
	dynamic.port

	result := {
		"documentId": doc.id,
		"resourceType": "kubernetes_pod",
		"resourceName": name,
		"searchKey": sprintf("kubernetes_pod[%s].spec.container.dynamic.port", [name]),
		"searchLine": common_lib.build_search_line(["resource", "kubernetes_pod", name, "spec", "container", "dynamic", "port"], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review the dynamic hostPort declaration; its evaluated port is unknown",
		"keyActualValue": sprintf("hostPort=unknown (dynamic port block); namespace=%s. User-Pod scope and runtime binding are not established.", [namespace_status(namespace)]),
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

is_system_namespace(namespace) {
	system_namespaces[namespace]
}

has_key(obj, key) {
	is_object(obj)
	object.keys(obj)[_] == key
}
