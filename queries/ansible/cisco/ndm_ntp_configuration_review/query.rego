package Cx

import data.generic.ansible as ansible_lib
import data.generic.common as common_lib

modules := {
	"cisco.ios.ios_ntp_global",
	"ios_ntp_global",
	"cisco.nxos.nxos_ntp_global",
	"nxos_ntp_global",
	"arista.eos.eos_ntp_global",
	"eos_ntp_global",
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
		"keyExpectedValue": "Review declared NTP authentication and time-source settings",
		"keyActualValue": sprintf("NTP authentication=%s; authentication keys=%s; servers=%s; peers=%s; master=%s; task loop=%s. NDM V-202112/V-264307/V-264308 declarations only; approved cryptography, authoritative source, frequency, effective synchronization, applicability and deployed state require external review.", [
			authentication_status(config, module),
			collection_status(config, "authentication_keys"),
			collection_status(config, "servers"),
			collection_status(config, "peers"),
			value_status(config, "master"),
			loop_status(task),
		]),
	}
}

authentication_status(config, module) = status {
	module == "arista.eos.eos_ntp_global"
	status := nested_value_status(config, "authenticate", "enable")
} else = status {
	module == "eos_ntp_global"
	status := nested_value_status(config, "authenticate", "enable")
} else = status {
	module == "cisco.nxos.nxos_ntp_global"
	status := value_status(config, "authenticate")
} else = status {
	module == "nxos_ntp_global"
	status := value_status(config, "authenticate")
} else = status {
	status := value_status(config, "authenticate")
}

nested_value_status(obj, parent, key) = status {
	has_key(obj, parent)
	value := obj[parent]
	is_object(value)
	status := value_status(value, key)
} else = "unknown" {
	has_key(obj, parent)
} else = "not declared"

value_status(obj, key) = status {
	has_key(obj, key)
	value := obj[key]
	is_boolean(value)
	status := sprintf("declared %v", [value])
} else = status {
	has_key(obj, key)
	value := obj[key]
	is_string(value)
	not is_template(value)
	status := sprintf("declared %s", [value])
} else = "unknown" {
	has_key(obj, key)
} else = "not declared"

collection_status(obj, key) = status {
	has_key(obj, key)
	value := obj[key]
	is_array(value)
	status := sprintf("declared %d entries", [count(value)])
} else = status {
	has_key(obj, key)
	value := obj[key]
	is_object(value)
	status := sprintf("declared %d entries", [count(object.keys(value))])
} else = "unknown" {
	has_key(obj, key)
} else = "not declared"

loop_status(task) = "declared; not expanded" {
	has_key(task, "loop")
} else = "declared; not expanded" {
	has_key(task, "with_items")
} else = "not declared"

has_key(obj, key) {
	object.keys(obj)[_] == key
}

is_template(value) {
	contains(value, "{{")
} else {
	contains(value, "${")
}

task_key(task, module) = key {
	name := object.get(task, "name", "")
	is_string(name)
	name != ""
	key := sprintf("name={{%s}}.{{%s}}", [name, module])
} else = key {
	key := sprintf("{{%s}}", [module])
}
