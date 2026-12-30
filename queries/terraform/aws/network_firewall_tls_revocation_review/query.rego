package Cx

import data.generic.common as common_lib

dynamic_blocks := {"tls_inspection_configuration", "server_certificate_configuration", "check_certificate_revocation_status"}

CxPolicy[result] {
	doc := input.document[i]
	config := doc.resource.aws_networkfirewall_tls_inspection_configuration[name]
	cert := certificate_config(config)
	review_needed(config, cert)
	result := {
		"documentId": doc.id,
		"resourceType": "aws_networkfirewall_tls_inspection_configuration",
		"resourceName": name,
		"searchKey": sprintf("aws_networkfirewall_tls_inspection_configuration[%s]", [name]),
		"searchLine": common_lib.build_search_line(["resource", "aws_networkfirewall_tls_inspection_configuration", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review server certificate revocation handling and applicability",
		"keyActualValue": sprintf("Certificate authority=%s; revoked status action=%s; unknown status action=%s; configuration=%s. Applicability and other validation controls require review.", [ca_status(cert), action_status(cert, "revoked_status_action"), action_status(cert, "unknown_status_action"), configuration_status(config)]),
	}
}

certificate_config(config) = cert {
	tls := object.get(config, "tls_inspection_configuration", null)
	is_object(tls)
	cert := object.get(tls, "server_certificate_configuration", null)
	is_object(cert)
} else = null {
	true
}

has_key(obj, key) {
	is_object(obj)
	object.keys(obj)[_] == key
}

configuration_status(config) = "unknown" {
	not is_object(certificate_config(config))
} else = "unknown" {
	walk(config, [_, node])
	is_object(node)
	dynamic := object.get(node, "dynamic", {})
	is_object(dynamic)
	key := object.keys(dynamic)[_]
	dynamic_blocks[key]
} else = "statically declared" {
	true
}

ca_status(cert) = "unknown" {
	not is_object(cert)
} else = "not declared" {
	object.get(cert, "certificate_authority_arn", null) == null
} else = "declared" {
	ca := cert.certificate_authority_arn
	is_string(ca)
	ca != ""
	not contains(ca, "${")
	not contains(ca, "{{")
	not contains(ca, "{%")
	not contains(ca, "{#")
} else = "unknown" {
	true
}

action_status(cert, key) = "unknown" {
	not is_object(cert)
} else = "unknown" {
	not has_key(cert, "check_certificate_revocation_status")
	dynamic := object.get(cert, "dynamic", {})
	common_lib.valid_key(dynamic, "check_certificate_revocation_status")
} else = "not declared" {
	not has_key(cert, "check_certificate_revocation_status")
} else = "unknown" {
	check := object.get(cert, "check_certificate_revocation_status", null)
	not is_object(check)
} else = "not declared" {
	check := cert.check_certificate_revocation_status
	not has_key(check, key)
} else = action {
	action := object.get(cert.check_certificate_revocation_status, key, null)
	action == "PASS"
} else = action {
	action := object.get(cert.check_certificate_revocation_status, key, null)
	action == "DROP"
} else = action {
	action := object.get(cert.check_certificate_revocation_status, key, null)
	action == "REJECT"
} else = "unknown" {
	true
}

inbound_only(cert) {
	ca_status(cert) == "not declared"
	not has_key(cert, "check_certificate_revocation_status")
	server := object.get(cert, "server_certificate", null)
	is_object(server)
} {
	ca_status(cert) == "not declared"
	not has_key(cert, "check_certificate_revocation_status")
	servers := object.get(cert, "server_certificate", null)
	is_array(servers)
	count(servers) > 0
}

review_needed(config, cert) {
	configuration_status(config) == "unknown"
} {
	ca_status(cert) == "unknown"
} {
	ca_status(cert) == "declared"
	action_status(cert, "revoked_status_action") != "DROP"
	action_status(cert, "revoked_status_action") != "REJECT"
} {
	ca_status(cert) == "declared"
	action_status(cert, "unknown_status_action") != "DROP"
	action_status(cert, "unknown_status_action") != "REJECT"
} {
	ca_status(cert) == "not declared"
	not inbound_only(cert)
}
