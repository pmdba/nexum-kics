package Cx

import data.generic.common as common_lib

resource_types := {
	"aws_nat_gateway",
	"azurerm_nat_gateway",
	"google_compute_router_nat",
	"oci_core_nat_gateway",
}

CxPolicy[result] {
	doc := input.document[i]
	resource_type := resource_types[_]
	resource := doc.resource[resource_type][name]
	result := {
		"documentId": doc.id,
		"resourceType": resource_type,
		"resourceName": name,
		"searchKey": sprintf("%s[%s]", [resource_type, name]),
		"searchLine": common_lib.build_search_line(["resource", resource_type, name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared NAT gateway applicability",
		"keyActualValue": sprintf("NAT gateway declaration; count/for_each=%s. NIP V-251360 SIPRNet applicability, exceptions and effective deployment require review.", [expansion_status(resource)]),
	}
}

expansion_status(resource) = "declared (instances unknown)" {
	object.keys(resource)[_] == "count"
} else = "declared (instances unknown)" {
	object.keys(resource)[_] == "for_each"
} else = "not declared" {
	true
}
