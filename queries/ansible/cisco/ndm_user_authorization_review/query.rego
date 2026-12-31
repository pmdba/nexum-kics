package Cx

import data.generic.ansible as ansible_lib
import data.generic.common as common_lib

modules := {"cisco.ios.ios_user", "ios_user"}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := modules[_]
	config := task[module]
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": task_key(task, module),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared network-device user authorization",
		"keyActualValue": sprintf("Cisco IOS user privilege=%s; role/view=%s; user-list=%s. NDM V-202017 role appropriateness, command authorization, AAA delegation and device applicability require review.", [privilege_status(config), role_status(config), aggregate_status(config)]),
	}
}

privilege_status(config) = status {
	value := object.get(config, "privilege", null)
	is_number(value)
	status := sprintf("level %v", [value])
} else = "unknown" {
	true
}

role_status(config) = status {
	value := object.get(config, "view", object.get(config, "role", null))
	is_string(value)
	not is_template(value)
	status := sprintf("declared %s", [value])
} else = "unknown" {
	true
}

aggregate_status(config) = "declared; not expanded" {
	has_key(config, "aggregate")
} else = "declared; not expanded" {
	has_key(config, "users")
} else = "declared; not expanded" {
	has_key(config, "collection")
} else = "not declared"

is_template(value) {
	contains(value, "{{")
} else {
	contains(value, "${")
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
