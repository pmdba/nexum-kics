package Cx

import data.generic.ansible as ansible_lib
import data.generic.common as common_lib

modules := {
	"cisco.ios.ios_logging_global",
	"ios_logging_global",
	"cisco.nxos.nxos_logging_global",
	"nxos_logging_global",
	"arista.eos.eos_logging_global",
	"eos_logging_global",
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := modules[_]
	module_config := task[module]
	config := object.get(module_config, "config", {})
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": task_key(task, module),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared remote logging destinations",
		"keyActualValue": sprintf("Remote log destinations=%s; task loop=%s. NDM V-202127/V-213467 declaration count only; audit content, separate-system status, centrality, boundary-device applicability, alert forwarding, effective delivery and deployed state require external evidence. Dynamic task expansion is not evaluated.", [remote_count_status(config, module), loop_status(task)]),
	}
}

remote_count_status(config, module) = status {
	module == "cisco.ios.ios_logging_global"
	status := host_count_status(config)
} else = status {
	module == "ios_logging_global"
	status := host_count_status(config)
} else = status {
	module == "cisco.nxos.nxos_logging_global"
	status := host_count_status(config)
} else = status {
	module == "nxos_logging_global"
	status := host_count_status(config)
} else = status {
	module == "arista.eos.eos_logging_global"
	status := eos_count_status(config)
} else = status {
	module == "eos_logging_global"
	status := eos_count_status(config)
}

host_count_status(config) = "not declared" {
	not has_key(config, "hosts")
} else = "unknown (null, template or unsupported collection shape)" {
	field_count(config, "hosts") < 0
} else = status {
	count := field_count(config, "hosts")
	status := sprintf("%d literal entries", [count])
}

eos_count_status(config) = "not declared" {
	not has_key(config, "hosts")
	not has_key(config, "vrfs")
} else = "unknown (null, template or unsupported collection shape)" {
	eos_host_count(config) < 0
} else = status {
	count := eos_host_count(config)
	status := sprintf("%d literal entries", [count])
}

eos_host_count(config) = total {
	has_key(config, "hosts")
	has_key(config, "vrfs")
	top_level := field_count(config, "hosts")
	nested := nested_hosts_count(config, "vrfs")
	top_level >= 0
	nested >= 0
	total := top_level + nested
} else = -1 {
	has_key(config, "hosts")
	has_key(config, "vrfs")
} else = result {
	has_key(config, "hosts")
	not has_key(config, "vrfs")
	result := field_count(config, "hosts")
} else = result {
	not has_key(config, "hosts")
	has_key(config, "vrfs")
	result := nested_hosts_count(config, "vrfs")
} else = 0

nested_hosts_count(config, key) = total {
	value := config[key]
	is_array(value)
	counts := [field_count(vrf, "hosts") | vrf := value[_]]
	unknowns := [item | item := counts[_]; item < 0]
	count(unknowns) == 0
	total := sum(counts)
} else = -1 {
	has_key(config, key)
} else = 0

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

loop_status(task) = "declared; not expanded" {
	has_key(task, "loop")
} else = "declared; not expanded" {
	has_key(task, "with_items")
} else = "not declared"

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
