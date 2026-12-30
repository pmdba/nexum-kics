package Cx

import data.generic.common as common_lib

CxPolicy[result] {
	doc := input.document[i]
	revocation := doc.resource.aws_lb_trust_store_revocation[name]
	result := {
		"documentId": doc.id,
		"resourceType": "aws_lb_trust_store_revocation",
		"resourceName": name,
		"searchKey": sprintf("aws_lb_trust_store_revocation[%s]", [name]),
		"searchLine": common_lib.build_search_line(["resource", "aws_lb_trust_store_revocation", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review the revocation source and its applicability",
		"keyActualValue": sprintf("Trust store=%s; S3 bucket=%s; S3 key=%s; object version=%s. Contents, DoD approval, listener association and runtime validation require review.", [required_status(revocation, "trust_store_arn"), required_status(revocation, "revocations_s3_bucket"), required_status(revocation, "revocations_s3_key"), version_status(revocation)]),
	}
}

literal(value) {
	is_string(value)
	value != ""
	not contains(value, "${")
	not contains(value, "{{")
	not contains(value, "{%")
	not contains(value, "{#")
}

required_status(obj, key) = "not declared" {
	object.get(obj, key, null) == null
} else = "declared" {
	literal(obj[key])
} else = "unknown" {
	true
}

version_status(obj) = "latest (default)" {
	object.get(obj, "revocations_s3_object_version", null) == null
} else = "declared" {
	literal(obj.revocations_s3_object_version)
} else = "unknown" {
	true
}
