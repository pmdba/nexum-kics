package Cx

import data.generic.common as common_lib

resource_types := {"iosxe_logging", "nxos_logging"}
iosxe_host_fields := {
	"ipv4_hosts",
	"ipv4_hosts_transport",
	"ipv4_vrf_hosts",
	"ipv4_vrf_hosts_transport",
	"ipv6_hosts",
	"ipv6_hosts_transport",
	"ipv6_vrf_hosts",
	"ipv6_vrf_hosts_transport",
}

CxPolicy[result] {
	doc := input.document[i]
	resource_type := resource_types[_]
	resource := doc.resource[resource_type][name]
	result := {
		"documentId": doc.id,
		"resourceType": resource_type,
		"resourceName": name,
		"searchKey": sprintf("%s[%s].remote log destinations", [resource_type, name]),
		"searchLine": common_lib.build_search_line(["resource", resource_type, name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared remote logging destinations",
		"keyActualValue": sprintf("Remote log destinations=%s. NDM V-202127/V-213467 declaration count only; audit content, separate-system status, centrality, boundary-device applicability, alert forwarding, effective delivery and deployed state require external evidence. Dynamic Terraform blocks are not expanded.", [remote_count_status(resource, resource_type)]),
	}
}

remote_count_status(resource, "iosxe_logging") = status {
	has_any(resource, iosxe_host_fields)
	total := field_count(resource, "ipv4_hosts") +
		field_count(resource, "ipv4_hosts_transport") +
		field_count(resource, "ipv4_vrf_hosts") +
		field_count(resource, "ipv4_vrf_hosts_transport") +
		field_count(resource, "ipv6_hosts") +
		field_count(resource, "ipv6_hosts_transport") +
		field_count(resource, "ipv6_vrf_hosts") +
		field_count(resource, "ipv6_vrf_hosts_transport")
	total < 0
	status := "unknown (null, expression or unsupported collection shape)"
} else = status {
	has_any(resource, iosxe_host_fields)
	total := field_count(resource, "ipv4_hosts") +
		field_count(resource, "ipv4_hosts_transport") +
		field_count(resource, "ipv4_vrf_hosts") +
		field_count(resource, "ipv4_vrf_hosts_transport") +
		field_count(resource, "ipv6_hosts") +
		field_count(resource, "ipv6_hosts_transport") +
		field_count(resource, "ipv6_vrf_hosts") +
		field_count(resource, "ipv6_vrf_hosts_transport")
	status := sprintf("%d literal entries", [total])
} else = "not declared"

remote_count_status(resource, "nxos_logging") = status {
	has_key(resource, "remote_destinations")
	field_count(resource, "remote_destinations") < 0
	status := "unknown (null, expression or unsupported collection shape)"
} else = status {
	has_key(resource, "remote_destinations")
	total := field_count(resource, "remote_destinations")
	status := sprintf("%d literal entries", [total])
} else = "not declared"

field_count(obj, key) = result {
	has_key(obj, key)
	value := obj[key]
	is_array(value)
	result := count(value)
} else = result {
	has_key(obj, key)
	value := obj[key]
	is_object(value)
	result := count(object.keys(value))
} else = -1 {
	has_key(obj, key)
} else = 0

has_any(obj, keys) {
	key := keys[_]
	has_key(obj, key)
}

has_key(obj, key) {
	object.keys(obj)[_] == key
}
