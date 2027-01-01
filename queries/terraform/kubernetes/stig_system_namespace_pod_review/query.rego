package Cx

import data.generic.common as common_lib
import data.generic.terraform as tf_lib

system_namespaces := {"kube-node-lease", "kube-public", "kube-system"}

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
	info := manifest_pod_info(manifest)
	kind := object.get(manifest, "kind", "")
	namespace := object.get(object.get(manifest, "metadata", {}), "namespace", null)
	namespace_needs_review(namespace)

	result := {
		"documentId": doc.id,
		"resourceType": "kubernetes_manifest",
		"resourceName": name,
		"searchKey": sprintf("kubernetes_manifest[%s].manifest.metadata.namespace", [name]),
		"searchLine": common_lib.build_search_line(["resource", "kubernetes_manifest", name, "manifest", "metadata", "namespace"], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review whether this declared Pod workload belongs in a source-listed system namespace; this is not a compliance determination",
		"keyActualValue": sprintf("kind=%s; namespace=%s. The declaration does not establish user-vs-management functionality or live Pod state.", [kind, namespace_status(namespace)]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	resource := doc.resource.kubernetes_pod[name]
	namespace := object.get(object.get(resource, "metadata", {}), "namespace", null)
	namespace_needs_review(namespace)

	result := {
		"documentId": doc.id,
		"resourceType": "kubernetes_pod",
		"resourceName": name,
		"searchKey": sprintf("kubernetes_pod[%s].metadata.namespace", [name]),
		"searchLine": common_lib.build_search_line(["resource", "kubernetes_pod", name, "metadata", "namespace"], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review whether this declared Pod belongs in a source-listed system namespace; this is not a compliance determination",
		"keyActualValue": sprintf("kind=Pod; namespace=%s. The declaration does not establish user-vs-management functionality or live Pod state.", [namespace_status(namespace)]),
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

CxPolicy[result] {
	doc := input.document[i]
	resource_type := object.keys(typed_workload_kinds)[_]
	resource := doc.resource[resource_type][name]
	spec_info := tf_lib.getSpecInfo(resource)
	spec_info.path != "spec"
	is_object(spec_info.spec)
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
		"keyExpectedValue": "Review declared Pod-producing workloads in source-listed system namespaces; this is not a compliance determination",
		"keyActualValue": sprintf("kind=%s; namespace=%s. The template does not establish a running Pod or user-vs-management functionality.", [typed_workload_kinds[resource_type], namespace_status(namespace)]),
	}
}

namespace_needs_review(namespace) {
	system_namespaces[namespace]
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
