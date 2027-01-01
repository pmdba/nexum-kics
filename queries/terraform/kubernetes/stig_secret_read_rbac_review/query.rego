package Cx

import data.generic.common as common_lib

typed_role_types := {"kubernetes_role", "kubernetes_cluster_role"}
read_verbs := {"get", "list", "watch", "*"}

CxPolicy[result] {
	doc := input.document[i]
	resource_type := typed_role_types[_]
	resource := doc.resource[resource_type][name]
	rules := object.get(resource, "rule", null)
	is_array(rules)
	rule := rules[rule_index]
	status := grant_status(rule)

	result := {
		"documentId": doc.id,
		"resourceType": resource_type,
		"resourceName": name,
		"searchKey": sprintf("%s[%s].rule[%d]", [resource_type, name, rule_index]),
		"searchLine": common_lib.build_search_line(["resource", resource_type, name, "rule", rule_index], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared Role/ClusterRole Secret read permissions, bindings, and documented need-to-know; this INFO signal is not an authorization finding",
		"keyActualValue": sprintf("Secret read rule status=%s. Bindings, effective access, and organizational justification are not evaluated.", [status]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	resource_type := typed_role_types[_]
	resource := doc.resource[resource_type][name]
	rule := object.get(resource, "rule", null)
	is_object(rule)
	status := grant_status(rule)

	result := {
		"documentId": doc.id,
		"resourceType": resource_type,
		"resourceName": name,
		"searchKey": sprintf("%s[%s].rule", [resource_type, name]),
		"searchLine": common_lib.build_search_line(["resource", resource_type, name, "rule"], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared Role/ClusterRole Secret read permissions, bindings, and documented need-to-know; this INFO signal is not an authorization finding",
		"keyActualValue": sprintf("Secret read rule status=%s. Bindings, effective access, and organizational justification are not evaluated.", [status]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	resource_type := typed_role_types[_]
	resource := doc.resource[resource_type][name]
	dynamic := object.get(resource, "dynamic", {})
	is_object(dynamic)
	dynamic.rule

	result := {
		"documentId": doc.id,
		"resourceType": resource_type,
		"resourceName": name,
		"searchKey": sprintf("%s[%s].dynamic.rule", [resource_type, name]),
		"searchLine": common_lib.build_search_line(["resource", resource_type, name, "dynamic", "rule"], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review dynamic Role/ClusterRole rules for Secret read permissions",
		"keyActualValue": "Role rule values are dynamic and unknown; bindings and effective authorization are not evaluated.",
	}
}

CxPolicy[result] {
	doc := input.document[i]
	resource := doc.resource.kubernetes_manifest[name]
	manifest := object.get(resource, "manifest", null)
	is_object(manifest)
	kind := object.get(manifest, "kind", "")
	{"Role", "ClusterRole"}[kind]
	rules := object.get(manifest, "rules", null)
	is_array(rules)
	rule := rules[rule_index]
	status := grant_status(rule)

	result := {
		"documentId": doc.id,
		"resourceType": "kubernetes_manifest",
		"resourceName": name,
		"searchKey": sprintf("kubernetes_manifest[%s].manifest.rules[%d]", [name, rule_index]),
		"searchLine": common_lib.build_search_line(["resource", "kubernetes_manifest", name, "manifest", "rules", rule_index], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared Role/ClusterRole Secret read permissions, bindings, and documented need-to-know; this INFO signal is not an authorization finding",
		"keyActualValue": sprintf("kind=%s; Secret read rule status=%s. Bindings, effective access, and organizational justification are not evaluated.", [kind, status]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	resource := doc.resource.kubernetes_manifest[name]
	manifest := object.get(resource, "manifest", null)
	is_object(manifest)
	kind := object.get(manifest, "kind", "")
	{"Role", "ClusterRole"}[kind]
	rules := object.get(manifest, "rules", null)
	is_object(rules)
	status := grant_status(rules)

	result := {
		"documentId": doc.id,
		"resourceType": "kubernetes_manifest",
		"resourceName": name,
		"searchKey": sprintf("kubernetes_manifest[%s].manifest.rules", [name]),
		"searchLine": common_lib.build_search_line(["resource", "kubernetes_manifest", name, "manifest", "rules"], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared Role/ClusterRole Secret read permissions, bindings, and documented need-to-know; this INFO signal is not an authorization finding",
		"keyActualValue": sprintf("kind=%s; Secret read rule status=%s. Bindings, effective access, and organizational justification are not evaluated.", [kind, status]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	resource := doc.resource.kubernetes_manifest[name]
	manifest := object.get(resource, "manifest", null)
	is_object(manifest)
	kind := object.get(manifest, "kind", "")
	{"Role", "ClusterRole"}[kind]
	has_key(manifest, "rules")
	rules := object.get(manifest, "rules", null)
	not is_array(rules)
	not is_object(rules)

	result := {
		"documentId": doc.id,
		"resourceType": "kubernetes_manifest",
		"resourceName": name,
		"searchKey": sprintf("kubernetes_manifest[%s].manifest.rules", [name]),
		"searchLine": common_lib.build_search_line(["resource", "kubernetes_manifest", name, "manifest", "rules"], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review unresolved Role/ClusterRole rules for Secret read permissions",
		"keyActualValue": sprintf("kind=%s; rules are unknown because the declared value is not a statically visible object or array. Bindings and effective authorization are not evaluated.", [kind]),
	}
}

grant_status(rule) = "declared Secret read verb" {
	is_object(rule)
	resources := object.get(rule, "resources", [])
	verbs := object.get(rule, "verbs", [])
	secret_resource(resources)
	read_verb(verbs)
} else = "unknown (resource set)" {
	is_object(rule)
	verbs := object.get(rule, "verbs", [])
	read_verb(verbs)
	resources := object.get(rule, "resources", null)
	not is_array(resources)
} else = "unknown (verb set)" {
	is_object(rule)
	resources := object.get(rule, "resources", [])
	secret_resource(resources)
	verbs := object.get(rule, "verbs", null)
	not is_array(verbs)
} else = "unknown (dynamic rule)" {
	is_object(rule)
	dynamic := object.get(rule, "dynamic", {})
	is_object(dynamic)
	count(object.keys(dynamic)) > 0
}

secret_resource(resources) {
	is_array(resources)
	resources[_] == "secrets"
} {
	is_array(resources)
	resources[_] == "*"
}

read_verb(verbs) {
	is_array(verbs)
	verbs[_] == read_verbs[_]
}

has_key(obj, key) {
	is_object(obj)
	object.keys(obj)[_] == key
}
