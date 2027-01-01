package Cx

import data.generic.common as common_lib
import data.generic.terraform as tf_lib

typed_container_types := {"container", "init_container"}
typed_pod_resource_types := {
	"kubernetes_pod",
	"kubernetes_deployment",
	"kubernetes_daemonset",
	"kubernetes_stateful_set",
	"kubernetes_job",
	"kubernetes_cron_job",
	"kubernetes_replication_controller",
}

CxPolicy[result] {
	doc := input.document[i]
	resource_type := typed_pod_resource_types[_]
	resources := doc.resource[resource_type]
	name := object.keys(resources)[_]
	resource := resources[name]
	spec_info := tf_lib.getSpecInfo(resource)
	container_type := typed_container_types[_]
	container_info := typed_container_info(spec_info.spec, container_type)
	container := container_info.container
	env := object.get(container, "env", null)
	is_object(env)
	secret_ref := object.get(object.get(env, "value_from", {}), "secret_key_ref", null)
	is_object(secret_ref)

	result := {
		"documentId": doc.id,
		"resourceType": resource_type,
		"resourceName": name,
		"searchKey": sprintf("%s[%s].%s.%s.env.value_from.secret_key_ref", [resource_type, name, spec_info.path, container_info.key]),
		"searchLine": typed_search_line(resource_type, name, spec_info.path, array.concat(container_info.path, ["env", "value_from", "secret_key_ref"])),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review Secret-backed environment-variable use under Kubernetes STIG V-242415",
		"keyActualValue": sprintf("A Secret key reference is declared in a container environment variable; secret name/key=%s. Runtime environment, approval, and compliance are not established.", [secret_ref_status(secret_ref)]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	resource := doc.resource.kubernetes_manifest[name]
	manifest := object.get(resource, "manifest", null)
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
		"resourceType": "kubernetes_manifest",
		"resourceName": name,
		"searchKey": sprintf("kubernetes_manifest[%s].manifest.%s[%d].%s", [name, container_key, container_index, field_key]),
		"searchLine": common_lib.build_search_line(array.concat(["resource", "kubernetes_manifest", name, "manifest"], array.concat(info.path, [container_key, container_index, field_key])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review unresolved container environment declarations for Secret references",
		"keyActualValue": sprintf("Container %s is explicitly declared but is not a statically visible array; Secret references are unknown. This INFO signal is review-only.", [field_key]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	resource := doc.resource.kubernetes_manifest[name]
	manifest := object.get(resource, "manifest", null)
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
		"resourceType": "kubernetes_manifest",
		"resourceName": name,
		"searchKey": sprintf("kubernetes_manifest[%s].manifest.%s[%d].env[%d].valueFrom", [name, container_key, container_index, env_index]),
		"searchLine": common_lib.build_search_line(array.concat(["resource", "kubernetes_manifest", name, "manifest"], array.concat(info.path, [container_key, container_index, "env", env_index, "valueFrom"])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review unresolved valueFrom declarations for possible Secret references",
		"keyActualValue": "valueFrom is explicitly declared but is not a statically visible object; the reference type and Secret identity are unknown.",
	}
}

CxPolicy[result] {
	doc := input.document[i]
	resource_type := typed_pod_resource_types[_]
	resources := doc.resource[resource_type]
	name := object.keys(resources)[_]
	resource := resources[name]
	spec_info := tf_lib.getSpecInfo(resource)
	container_type := typed_container_types[_]
	container_info := typed_container_info(spec_info.spec, container_type)
	container := container_info.container
	dynamic := object.get(container, "dynamic", {})
	is_object(dynamic)
	dynamic_key := {"env", "env_from"}[_]
	dynamic[dynamic_key]

	result := {
		"documentId": doc.id,
		"resourceType": resource_type,
		"resourceName": name,
		"searchKey": sprintf("%s[%s].%s.%s.dynamic.%s", [resource_type, name, spec_info.path, container_info.key, dynamic_key]),
		"searchLine": typed_search_line(resource_type, name, spec_info.path, array.concat(container_info.path, ["dynamic", dynamic_key])),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review dynamic container environment declarations; Secret references cannot be determined statically",
		"keyActualValue": sprintf("Container %s values are dynamic and Secret references are unknown; this INFO signal is review-only.", [dynamic_key]),
	}
}

has_key(obj, key) {
	is_object(obj)
	object.keys(obj)[_] == key
}
CxPolicy[result] {
	doc := input.document[i]
	resource_type := typed_pod_resource_types[_]
	resources := doc.resource[resource_type]
	name := object.keys(resources)[_]
	resource := resources[name]
	spec_info := tf_lib.getSpecInfo(resource)
	container_type := typed_container_types[_]
	container_info := typed_container_info(spec_info.spec, container_type)
	container := container_info.container
	envs := object.get(container, "env", null)
	is_array(envs)
	env := envs[env_index]
	is_object(env)
	secret_ref := object.get(object.get(env, "value_from", {}), "secret_key_ref", null)
	is_object(secret_ref)

	result := {
		"documentId": doc.id,
		"resourceType": resource_type,
		"resourceName": name,
		"searchKey": sprintf("%s[%s].%s.%s.env[%d].value_from.secret_key_ref", [resource_type, name, spec_info.path, container_info.key, env_index]),
		"searchLine": typed_search_line(resource_type, name, spec_info.path, array.concat(container_info.path, ["env", env_index, "value_from", "secret_key_ref"])),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review Secret-backed environment-variable use under Kubernetes STIG V-242415",
		"keyActualValue": sprintf("A Secret key reference is declared in a container environment variable; secret name/key=%s. Runtime environment, approval, and compliance are not established.", [secret_ref_status(secret_ref)]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	resource_type := typed_pod_resource_types[_]
	resources := doc.resource[resource_type]
	name := object.keys(resources)[_]
	resource := resources[name]
	spec_info := tf_lib.getSpecInfo(resource)
	container_type := typed_container_types[_]
	container_info := typed_container_info(spec_info.spec, container_type)
	container := container_info.container
	env_from := object.get(container, "env_from", null)
	is_object(env_from)
	secret_ref := object.get(env_from, "secret_ref", null)
	is_object(secret_ref)

	result := {
		"documentId": doc.id,
		"resourceType": resource_type,
		"resourceName": name,
		"searchKey": sprintf("%s[%s].%s.%s.env_from.secret_ref", [resource_type, name, spec_info.path, container_info.key]),
		"searchLine": typed_search_line(resource_type, name, spec_info.path, array.concat(container_info.path, ["env_from", "secret_ref"])),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review Secret-backed environment-variable use under Kubernetes STIG V-242415",
		"keyActualValue": sprintf("A Secret reference is declared through env_from; secret name=%s. Runtime environment, approval, and compliance are not established.", [secret_ref_status(secret_ref)]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	resource_type := typed_pod_resource_types[_]
	resources := doc.resource[resource_type]
	name := object.keys(resources)[_]
	resource := resources[name]
	spec_info := tf_lib.getSpecInfo(resource)
	container_type := typed_container_types[_]
	container_info := typed_container_info(spec_info.spec, container_type)
	container := container_info.container
	env_from := object.get(container, "env_from", null)
	is_array(env_from)
	item := env_from[index]
	is_object(item)
	secret_ref := object.get(item, "secret_ref", null)
	is_object(secret_ref)

	result := {
		"documentId": doc.id,
		"resourceType": resource_type,
		"resourceName": name,
		"searchKey": sprintf("%s[%s].%s.%s.env_from[%d].secret_ref", [resource_type, name, spec_info.path, container_info.key, index]),
		"searchLine": typed_search_line(resource_type, name, spec_info.path, array.concat(container_info.path, ["env_from", index, "secret_ref"])),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review Secret-backed environment-variable use under Kubernetes STIG V-242415",
		"keyActualValue": sprintf("A Secret reference is declared through env_from; secret name=%s. Runtime environment, approval, and compliance are not established.", [secret_ref_status(secret_ref)]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	resource := doc.resource.kubernetes_manifest[name]
	manifest := object.get(resource, "manifest", null)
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
	secret_ref := object.get(object.get(env, "valueFrom", {}), "secretKeyRef", null)
	is_object(secret_ref)

	result := {
		"documentId": doc.id,
		"resourceType": "kubernetes_manifest",
		"resourceName": name,
		"searchKey": sprintf("kubernetes_manifest[%s].manifest.%s[%d].env[%d].valueFrom.secretKeyRef", [name, container_key, container_index, env_index]),
		"searchLine": common_lib.build_search_line(array.concat(["resource", "kubernetes_manifest", name, "manifest"], array.concat(info.path, [container_key, container_index, "env", env_index, "valueFrom", "secretKeyRef"])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review Secret-backed environment-variable use under Kubernetes STIG V-242415",
		"keyActualValue": sprintf("A Secret key reference is declared in a container environment variable; secret name/key=%s. Runtime environment, approval, and compliance are not established.", [secret_ref_status(secret_ref)]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	resource := doc.resource.kubernetes_manifest[name]
	manifest := object.get(resource, "manifest", null)
	is_object(manifest)
	info := manifest_pod_info(manifest)
	container_key := {"containers", "initContainers"}[_]
	containers := object.get(info.spec, container_key, [])
	is_array(containers)
	container := containers[container_index]
	env_from := object.get(container, "envFrom", [])
	is_array(env_from)
	env_item := env_from[index]
	is_object(env_item)
	secret_ref := object.get(env_item, "secretRef", null)
	is_object(secret_ref)

	result := {
		"documentId": doc.id,
		"resourceType": "kubernetes_manifest",
		"resourceName": name,
		"searchKey": sprintf("kubernetes_manifest[%s].manifest.%s[%d].envFrom[%d].secretRef", [name, container_key, container_index, index]),
		"searchLine": common_lib.build_search_line(array.concat(["resource", "kubernetes_manifest", name, "manifest"], array.concat(info.path, [container_key, container_index, "envFrom", index, "secretRef"])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review Secret-backed environment-variable use under Kubernetes STIG V-242415",
		"keyActualValue": sprintf("A Secret reference is declared through envFrom; secret name=%s. Runtime environment, approval, and compliance are not established.", [secret_ref_status(secret_ref)]),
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
	name := object.get(ref, "name", null)
	name == null
} else = "unknown" {
	name := object.get(ref, "name", "")
	is_template(name)
} else = name {
	name := object.get(ref, "name", "unknown")
	not is_template(name)
}

is_template(value) {
	is_string(value)
	contains(value, "${")
} {
	is_string(value)
	contains(value, "{{")
} {
	is_string(value)
	contains(value, "{%")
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
