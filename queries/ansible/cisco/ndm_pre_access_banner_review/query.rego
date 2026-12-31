package Cx

import data.generic.ansible as ansible_lib
import data.generic.common as common_lib

modules := {
	"cisco.ios.ios_banner",
	"ios_banner",
	"arista.eos.eos_banner",
	"eos_banner",
	"junipernetworks.junos.junos_banner",
	"junos_banner",
	"vyos.vyos.vyos_banner",
	"vyos_banner",
}

pre_access_types := {"login", "pre-login"}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := modules[_]
	config := task[module]
	kind := banner_kind(config)
	pre_access_types[kind]
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.banner", [task_key(task, module)]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared network-device pre-access notice banner",
		"keyActualValue": sprintf("Network-device %s banner=%s; text=%s; state=%s; active=%s; loop=%s. NDM V-202020 approved wording and effective pre-access display require review.", [module, kind, text_status(config), state_status(config), active_status(config, module), loop_status(task)]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := modules[_]
	config := task[module]
	banner_kind(config) == "unknown"
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.banner", [task_key(task, module)]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared network-device pre-access notice banner",
		"keyActualValue": sprintf("Network-device %s banner type is unknown; text=%s; state=%s; active=%s; loop=%s. NDM V-202020 pre-access applicability and effective display require review.", [module, text_status(config), state_status(config), active_status(config, module), loop_status(task)]),
	}
}

banner_kind(config) = kind {
	value := object.get(config, "banner", null)
	is_string(value)
	not is_template(value)
	kind := lower(value)
} else = "unknown" {
	true
}

text_status(config) = "unknown" {
	value := object.get(config, "text", null)
	not is_string(value)
} else = "unknown" {
	value := object.get(config, "text", null)
	is_string(value)
	is_template(value)
} else = "empty" {
	value := object.get(config, "text", null)
	is_string(value)
	not is_template(value)
	trim(value, " \t\r\n") == ""
} else = "literal" {
	value := object.get(config, "text", null)
	is_string(value)
	not is_template(value)
	trim(value, " \t\r\n") != ""
}

state_status(config) = "unknown" {
	value := object.get(config, "state", "present")
	not is_string(value)
} else = "unknown" {
	value := object.get(config, "state", "present")
	is_string(value)
	is_template(value)
} else = state {
	value := object.get(config, "state", "present")
	is_string(value)
	not is_template(value)
	state := lower(value)
}

active_status(config, module) = "not applicable" {
	module != "junipernetworks.junos.junos_banner"
	module != "junos_banner"
} else = "true (default)" {
	{"junipernetworks.junos.junos_banner", "junos_banner"}[module]
	not has_key(config, "active")
} else = "unknown" {
	{"junipernetworks.junos.junos_banner", "junos_banner"}[module]
	value := object.get(config, "active", null)
	value != true
	value != false
} else = "true" {
	{"junipernetworks.junos.junos_banner", "junos_banner"}[module]
	object.get(config, "active", null) == true
} else = "false" {
	{"junipernetworks.junos.junos_banner", "junos_banner"}[module]
	object.get(config, "active", null) == false
}

loop_status(task) = "declared; not expanded" {
	has_key(task, "loop")
} else = "declared; not expanded" {
	has_key(task, "with_items")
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
