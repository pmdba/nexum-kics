package Cx

import data.generic.ansible as ansible_lib
import data.generic.common as common_lib

modules := {
	"cisco.nxos.nxos_aaa_server_host",
	"nxos_aaa_server_host",
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := modules[_]
	module_config := task[module]
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": task_key(task, module),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared NX-OS AAA server-host settings",
		"keyActualValue": sprintf("server_type=%s; address=%s; task loop=%s. NDM V-202132 server-host declaration review only; this does not establish primary authentication method order, server-group membership, use on management lines, effective authentication, actual distinct-server count or boundary-device applicability. Shared-secret values are withheld; task loops and dynamic includes are not expanded.", [
			field_status(module_config, "server_type"),
			field_status(module_config, "address"),
			loop_status(task),
		]),
	}
}

field_status(obj, key) = status {
	has_key(obj, key)
	value := obj[key]
	is_string(value)
	not is_template(value)
	status := sprintf("declared %s", [value])
} else = "unknown" {
	has_key(obj, key)
} else = "not declared"

has_key(obj, key) {
	is_object(obj)
	object.keys(obj)[_] == key
}

loop_status(task) = "declared; not expanded" {
	has_key(task, "loop")
} else = "declared; not expanded" {
	has_key(task, "with_items")
} else = "not declared"

task_key(task, module) = key {
	name := object.get(task, "name", "")
	is_string(name)
	name != ""
	key := sprintf("name={{%s}}.{{%s}}", [name, module])
} else = key {
	key := sprintf("{{%s}}", [module])
}

is_template(value) {
	contains(value, "{{")
} else {
	contains(value, "${")
}
