package Cx

import data.generic.common as common_lib

CxPolicy[result] {
	doc := input.document[i]
	profile := doc.resource.google_network_security_security_profile[name]
	status := profile_status(profile)
	status != "other"
	result := {
		"documentId": doc.id,
		"resourceType": "google_network_security_security_profile",
		"resourceName": name,
		"searchKey": sprintf("google_network_security_security_profile[%s]", [name]),
		"searchLine": common_lib.build_search_line(["resource", "google_network_security_security_profile", name], []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared application-layer inspection profile",
		"keyActualValue": sprintf("Google Cloud security profile type=%s. NIP V-251367 applicability, DPI capability, perimeter traffic and effective deployment require review.", [status]),
	}
}

profile_status(profile) = value {
	value := object.get(profile, "type", null)
	{"THREAT_PREVENTION", "URL_FILTERING", "WILDFIRE_ANALYSIS"}[value]
} else = "other" {
	{"CUSTOM_MIRRORING", "CUSTOM_INTERCEPT"}[object.get(profile, "type", null)]
} else = "unknown" {
	true
}
