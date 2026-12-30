package Cx

import data.generic.common as common_lib

CxPolicy[result] {
	doc := input.document[i]
	enabler := doc.resource.aws_inspector2_enabler[name]
	review_needed(enabler)
	result := {
		"documentId": doc.id,
		"resourceType": "aws_inspector2_enabler",
		"resourceName": name,
		"searchKey": sprintf("aws_inspector2_enabler[%s]", [name]),
		"searchLine": common_lib.build_search_line(["resource", "aws_inspector2_enabler", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review scanner scope and applicable workloads",
		"keyActualValue": sprintf("EC2 scan type=%s; scan type list=%s; account scope=%s. Applicability and scanner qualification require review.", [ec2_status(enabler), types_status(enabler), account_status(enabler)]),
	}
}

valid_type(value) {
	{"EC2", "ECR", "LAMBDA", "LAMBDA_CODE", "CODE_REPOSITORY"}[value]
}

unknown_type(values) {
	value := values[_]
	not valid_type(value)
}

types_status(enabler) = "not declared" {
	object.get(enabler, "resource_types", null) == null
} else = "unknown" {
	not is_array(enabler.resource_types)
} else = "empty" {
	count(enabler.resource_types) == 0
} else = "unknown" {
	unknown_type(enabler.resource_types)
} else = "statically declared" {
	true
}

ec2_status(enabler) = "declared" {
	values := object.get(enabler, "resource_types", null)
	is_array(values)
	values[_] == "EC2"
} else = "not declared" {
	types_status(enabler) == "statically declared"
} else = "unknown" {
	true
}

valid_account(value) {
	is_string(value)
	regex.match("^[0-9]{12}$", value)
}

unknown_account(values) {
	value := values[_]
	not valid_account(value)
}

account_status(enabler) = "not declared" {
	object.get(enabler, "account_ids", null) == null
} else = "unknown" {
	not is_array(enabler.account_ids)
} else = "empty" {
	count(enabler.account_ids) == 0
} else = "unknown" {
	unknown_account(enabler.account_ids)
} else = "statically declared" {
	true
}

review_needed(enabler) {
	ec2_status(enabler) != "declared"
} {
	types_status(enabler) != "statically declared"
} {
	account_status(enabler) != "statically declared"
}
