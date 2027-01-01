package Cx

import data.generic.common as common_lib

review_namespaces := {"default", "kube-public", "kube-node-lease"}

namespaced_kinds := {
	"Pod", "Service", "Deployment", "ReplicaSet", "StatefulSet",
	"DaemonSet", "Job", "CronJob", "ReplicationController", "ConfigMap",
	"Secret", "ServiceAccount", "Role", "RoleBinding", "NetworkPolicy",
	"PersistentVolumeClaim", "Ingress",
}

typed_workload_kinds := {
	"kubernetes_deployment": "Deployment",
	"kubernetes_daemonset": "DaemonSet",
	"kubernetes_stateful_set": "StatefulSet",
	"kubernetes_job": "Job",
	"kubernetes_cron_job": "CronJob",
	"kubernetes_replication_controller": "ReplicationController",
}

CxPolicy[result] {
	doc := input.document[i]
	resource := doc.resource.kubernetes_manifest[name]
	manifest := object.get(resource, "manifest", null)
	is_object(manifest)
	kind := object.get(manifest, "kind", "")
	namespaced_kinds[kind]
	metadata := object.get(manifest, "metadata", {})
	namespace := object.get(metadata, "namespace", null)
	namespace_needs_review(namespace)
	not is_kubernetes_service(manifest)

	result := {
		"documentId": doc.id,
		"resourceType": "kubernetes_manifest",
		"resourceName": name,
		"searchKey": sprintf("kubernetes_manifest[%s].manifest.metadata.namespace", [name]),
		"searchLine": common_lib.build_search_line(["resource", "kubernetes_manifest", name, "manifest", "metadata", "namespace"], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared resources in the source-listed default namespaces; this is not a compliance determination",
		"keyActualValue": sprintf("kind=%s; namespace=%s. User ownership and live cluster contents are not established.", [kind, namespace_status(namespace)]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	resource := doc.resource.kubernetes_pod[name]
	metadata := object.get(resource, "metadata", {})
	namespace := object.get(metadata, "namespace", null)
	namespace_needs_review(namespace)

	result := {
		"documentId": doc.id,
		"resourceType": "kubernetes_pod",
		"resourceName": name,
		"searchKey": sprintf("kubernetes_pod[%s].metadata.namespace", [name]),
		"searchLine": common_lib.build_search_line(["resource", "kubernetes_pod", name, "metadata", "namespace"], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared Pods in the source-listed default namespaces; this is not a compliance determination",
		"keyActualValue": sprintf("kind=Pod; namespace=%s. User ownership and live cluster contents are not established.", [namespace_status(namespace)]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	resource_type := object.keys(typed_workload_kinds)[_]
	resource := doc.resource[resource_type][name]
	metadata := object.get(resource, "metadata", {})
	namespace := object.get(metadata, "namespace", null)
	namespace_needs_review(namespace)

	result := {
		"documentId": doc.id,
		"resourceType": resource_type,
		"resourceName": name,
		"searchKey": sprintf("%s[%s].metadata.namespace", [resource_type, name]),
		"searchLine": common_lib.build_search_line(["resource", resource_type, name, "metadata", "namespace"], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared resources in the source-listed default namespaces; this is not a compliance determination",
		"keyActualValue": sprintf("kind=%s; namespace=%s. User ownership and live cluster contents are not established.", [typed_workload_kinds[resource_type], namespace_status(namespace)]),
	}
}

namespace_needs_review(namespace) {
	review_namespaces[namespace]
} {
	namespace_status(namespace) == "unknown"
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

is_kubernetes_service(manifest) {
	object.get(manifest, "kind", "") == "Service"
	metadata := object.get(manifest, "metadata", {})
	object.get(metadata, "name", "") == "kubernetes"
}
