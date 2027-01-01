package Cx

import data.generic.common as common_lib
import data.generic.terraform as tf_lib

system_namespaces := {"kube-system", "kube-node-lease", "kube-public"}
typed_workload_resource_types := {
	"kubernetes_deployment",
	"kubernetes_daemonset",
	"kubernetes_stateful_set",
	"kubernetes_job",
	"kubernetes_cron_job",
	"kubernetes_replication_controller",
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

CxPolicy[result] {
	doc := input.document[i]
	resource_type := typed_workload_resource_types[_]
	resource := doc.resource[resource_type][name]
	spec_info := tf_lib.getSpecInfo(resource)
	namespace := object.get(object.get(resource, "metadata", {}), "namespace", null)
	not is_system_namespace(namespace)
	container_type := {"container", "init_container"}[_]
	container_info := typed_container_info(spec_info.spec, container_type)
	container := container_info.container
	port_info := typed_port_info(container)
	port := port_info.port
	has_key(port, "host_port")
	host_port := object.get(port, "host_port", null)
	host_port_needs_review(host_port)

	result := {
		"documentId": doc.id,
		"resourceType": resource_type,
		"resourceName": name,
		"searchKey": sprintf("%s[%s].%s.%s.%s.host_port", [resource_type, name, spec_info.path, container_info.key, port_info.key]),
		"searchLine": typed_search_line(resource_type, name, spec_info.path, array.concat(container_info.path, array.concat(port_info.path, ["host_port"]))),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared hostPort values below 1024 under V-242414; this INFO signal is not a compliance determination",
		"keyActualValue": sprintf("hostPort=%s; namespace=%s. The source defines privileged ports as below 1024; user-Pod scope and runtime binding are not established.", [host_port_status(host_port), namespace_status(namespace)]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	resource_type := typed_workload_resource_types[_]
	resource := doc.resource[resource_type][name]
	spec_info := tf_lib.getSpecInfo(resource)
	namespace := object.get(object.get(resource, "metadata", {}), "namespace", null)
	not is_system_namespace(namespace)
	container_type := {"container", "init_container"}[_]
	container_info := typed_container_info(spec_info.spec, container_type)
	container := container_info.container
	dynamic := object.get(container, "dynamic", {})
	is_object(dynamic)
	dynamic.port

	result := {
		"documentId": doc.id,
		"resourceType": resource_type,
		"resourceName": name,
		"searchKey": sprintf("%s[%s].%s.%s.dynamic.port", [resource_type, name, spec_info.path, container_info.key]),
		"searchLine": typed_search_line(resource_type, name, spec_info.path, array.concat(container_info.path, ["dynamic", "port"])),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review dynamic hostPort declarations; their evaluated values are unknown",
		"keyActualValue": sprintf("hostPort=unknown (dynamic port block); namespace=%s. User-Pod scope and runtime binding are not established.", [namespace_status(namespace)]),
	}
}

typed_search_line(resource_type, name, spec_path, tail) = common_lib.build_search_line(array.concat(["resource", resource_type, name], array.concat(split(spec_path, "."), tail)), [])

typed_container_info(spec, container_type) = {"container": container, "path": [container_type], "key": container_type} {
	container := object.get(spec, container_type, null)
	is_object(container)
} else = {"container": container, "path": [container_type, index], "key": sprintf("%s[%d]", [container_type, index])} {
	containers := object.get(spec, container_type, [])
	is_array(containers)
	container := containers[index]
	is_object(container)
}

typed_port_info(container) = {"port": port, "path": ["port"], "key": "port"} {
	port := object.get(container, "port", null)
	is_object(port)
} else = {"port": port, "path": ["port", index], "key": sprintf("port[%d]", [index])} {
	ports := object.get(container, "port", [])
	is_array(ports)
	port := ports[index]
	is_object(port)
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
