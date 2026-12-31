package Cx

import data.generic.common as common_lib

CxPolicy[result] {
	doc := input.document[i]
	resource := doc.resource.kubernetes_manifest[name]
	manifest := object.get(resource, "manifest", null)
	is_object(manifest)
	object.get(manifest, "kind", "") == "PodSecurityPolicy"
	spec := object.get(manifest, "spec", {})

	result := {
		"documentId": doc.id,
		"resourceType": "kubernetes_manifest",
		"resourceName": name,
		"searchKey": sprintf("kubernetes_manifest[%s].manifest.spec", [name]),
		"searchLine": common_lib.build_search_line(["resource", "kubernetes_manifest", name, "manifest", "spec"], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review legacy PodSecurityPolicy fields against V-242437 and confirm cluster-version applicability",
		"keyActualValue": sprintf("PodSecurityPolicy apiVersion=%s; runAsUser=%s; supplementalGroups=%s; fsGroup=%s. This INFO observation does not establish API availability, admission enforcement, or compliance.", [
			object.get(manifest, "apiVersion", "unknown"),
			field_status(spec, "runAsUser"),
			field_status(spec, "supplementalGroups"),
			field_status(spec, "fsGroup"),
		]),
	}
}

field_status(spec, key) = "unknown (missing)" {
	not has_key(spec, key)
} else = "unknown (null or non-object)" {
	value := object.get(spec, key, null)
	value == null
} else = "unknown (expression or dynamic value)" {
	value := object.get(spec, key, null)
	contains_template(value)
} else = value {
	value := object.get(spec, key, null)
	not contains_template(value)
	value != null
}

contains_template(value) {
	is_string(value)
	contains(value, "${")
} {
	is_string(value)
	contains(value, "{{")
} {
	is_string(value)
	contains(value, "{%")
} {
	is_object(value)
	dynamic := object.get(value, "dynamic", {})
	is_object(dynamic)
	count(object.keys(dynamic)) > 0
} {
	walk(value, [_, nested])
	is_string(nested)
	contains_template_string(nested)
}

contains_template_string(value) {
	contains(value, "${")
} {
	contains(value, "{{")
} {
	contains(value, "{%")
}

has_key(obj, key) {
	is_object(obj)
	object.keys(obj)[_] == key
}
