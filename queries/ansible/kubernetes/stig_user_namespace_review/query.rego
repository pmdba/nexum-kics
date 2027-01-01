package Cx

import data.generic.ansible as ansible_lib
import data.generic.common as common_lib

review_namespaces := {"default", "kube-public", "kube-node-lease"}

namespaced_kinds := {
	"Pod", "Service", "Deployment", "ReplicaSet", "StatefulSet",
	"DaemonSet", "Job", "CronJob", "ReplicationController", "ConfigMap",
	"Secret", "ServiceAccount", "Role", "RoleBinding", "NetworkPolicy",
	"PersistentVolumeClaim", "Ingress",
}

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
	kind := object.get(manifest, "kind", "")
	namespaced_kinds[kind]
	metadata := object.get(manifest, "metadata", {})
	namespace := object.get(metadata, "namespace", object.get(config, "namespace", null))
	namespace_needs_review(namespace)
	not is_kubernetes_service(manifest)
	definition_path := array.concat(["playbooks"], array.concat(path, [module, definition_key]))
	task_path := array.concat(["playbooks"], array.concat(path, [module]))
	search_path := namespace_search_path(metadata, config, definition_path, task_path)
	search_key := namespace_search_key(metadata, config, module, definition_key)

	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": search_key,
		"searchLine": common_lib.build_search_line(search_path, []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared resources in the source-listed default namespaces; this is not a compliance determination",
		"keyActualValue": sprintf("kind=%s; namespace=%s; task state=%s. User ownership, task execution, and live cluster contents are not established.", [kind, namespace_status(namespace), state_status(config)]),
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
	kind := object.get(manifest, "kind", "")
	namespaced_kinds[kind]
	metadata := object.get(manifest, "metadata", {})
	namespace := object.get(metadata, "namespace", object.get(config, "namespace", null))
	namespace_needs_review(namespace)
	not is_kubernetes_service(manifest)
	definition_path := array.concat(["playbooks"], array.concat(path, [module, definition_key, index]))
	task_path := array.concat(["playbooks"], array.concat(path, [module]))
	search_path := namespace_search_path(metadata, config, definition_path, task_path)
	search_key := namespace_search_key_for_list(metadata, config, module, definition_key, index)

	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": search_key,
		"searchLine": common_lib.build_search_line(search_path, []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared resources in the source-listed default namespaces; this is not a compliance determination",
		"keyActualValue": sprintf("kind=%s; namespace=%s; task state=%s. User ownership, task execution, and live cluster contents are not established.", [kind, namespace_status(namespace), state_status(config)]),
	}
}

namespace_search_path(metadata, config, definition_path, task_path) = path {
	has_key(metadata, "namespace")
	path := array.concat(definition_path, ["metadata", "namespace"])
} else = path {
	not has_key(metadata, "namespace")
	has_key(config, "namespace")
	path := array.concat(task_path, ["namespace"])
} else = path {
	not has_key(metadata, "namespace")
	not has_key(config, "namespace")
	path := array.concat(definition_path, ["metadata", "namespace"])
}

namespace_search_key(metadata, config, module, definition_key) = sprintf("%s.namespace", [module]) {
	not has_key(metadata, "namespace")
	has_key(config, "namespace")
} else = sprintf("%s.%s.metadata.namespace", [module, definition_key]) {
	true
}

namespace_search_key_for_list(metadata, config, module, definition_key, index) = sprintf("%s.namespace", [module]) {
	not has_key(metadata, "namespace")
	has_key(config, "namespace")
} else = sprintf("%s.%s[%d].metadata.namespace", [module, definition_key, index]) {
	true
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

state_status(config) = "default present" {
	not has_key(config, "state")
} else = "unknown" {
	state := object.get(config, "state", null)
	not is_string(state)
} else = "unknown" {
	state := object.get(config, "state", "")
	contains(state, "{{")
} else = state {
	state := object.get(config, "state", "present")
	is_string(state)
	not contains(state, "{{")
}

is_kubernetes_service(manifest) {
	object.get(manifest, "kind", "") == "Service"
	metadata := object.get(manifest, "metadata", {})
	object.get(metadata, "name", "") == "kubernetes"
}

has_key(obj, key) {
	is_object(obj)
	object.keys(obj)[_] == key
}
