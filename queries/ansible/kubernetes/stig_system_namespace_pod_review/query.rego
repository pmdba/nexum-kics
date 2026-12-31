package Cx

import data.generic.ansible as ansible_lib
import data.generic.common as common_lib

system_namespaces := {"kube-node-lease", "kube-public", "kube-system"}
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
	kind := object.get(manifest, "kind", "")
	namespace := object.get(object.get(manifest, "metadata", {}), "namespace", object.get(config, "namespace", null))
	namespace_needs_review(namespace)

	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.%s.metadata.namespace", [module, definition_key]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module, definition_key, "metadata", "namespace"])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review whether this declared Pod workload belongs in a source-listed system namespace; this is not a compliance determination",
		"keyActualValue": sprintf("kind=%s; namespace=%s; task state=%s. The declaration does not establish user-vs-management functionality, task execution, or live Pod state.", [kind, namespace_status(namespace), state_status(config)]),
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
	info := manifest_pod_info(manifest)
	kind := object.get(manifest, "kind", "")
	namespace := object.get(object.get(manifest, "metadata", {}), "namespace", object.get(config, "namespace", null))
	namespace_needs_review(namespace)

	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.%s[%d].metadata.namespace", [module, definition_key, index]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module, definition_key, index, "metadata", "namespace"])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review whether this declared Pod workload belongs in a source-listed system namespace; this is not a compliance determination",
		"keyActualValue": sprintf("kind=%s; namespace=%s; task state=%s. The declaration does not establish user-vs-management functionality, task execution, or live Pod state.", [kind, namespace_status(namespace), state_status(config)]),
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
