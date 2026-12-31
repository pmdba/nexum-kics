package Cx

import data.generic.ansible as ansible_lib
import data.generic.common as common_lib

modules := {
	"amazon.aws.ec2_vpc_nat_gateway",
	"ec2_vpc_nat_gateway",
	"azure.azcollection.azure_rm_natgateway",
	"azure_rm_natgateway",
	"oracle.oci.oci_network_nat_gateway",
	"oci_network_nat_gateway",
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := modules[_]
	config := task[module]
	state := state_status(config)
	state != "absent"
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": task_key(task, module),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared NAT gateway applicability",
		"keyActualValue": sprintf("NAT gateway task; state=%s; loop=%s. NIP V-251360 SIPRNet applicability, exceptions and effective deployment require review.", [state, loop_status(task)]),
	}
}

state_status(config) = "unknown" {
	not is_object(config)
} else = "present (default)" {
	not has_key(config, "state")
} else = state {
	state := object.get(config, "state", null)
	{"present", "absent"}[state]
} else = "unknown" {
	true
}

loop_status(task) = "declared" {
	has_key(task, "loop")
} else = "not declared" {
	true
}

has_key(obj, key) {
	object.keys(obj)[_] == key
}

task_key(task, module) = key {
	name := object.get(task, "name", "")
	is_string(name)
	name != ""
	key := sprintf("name={{%s}}.{{%s}}", [name, module])
} else = key {
	key := sprintf("{{%s}}", [module])
}
