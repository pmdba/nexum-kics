package Cx

import data.generic.ansible as ansible_lib
import data.generic.common as common_lib

text_modules := {
	"ansible.builtin.lineinfile": true,
	"lineinfile": true,
	"ansible.builtin.copy": true,
	"copy": true,
	"ansible.builtin.blockinfile": true,
	"blockinfile": true,
	"ansible.builtin.template": true,
	"template": true,
	"ansible.builtin.replace": true,
	"replace": true,
	"ansible.builtin.assemble": true,
	"assemble": true,
	"ansible.builtin.get_url": true,
	"get_url": true,
}

line_modules := {
	"ansible.builtin.lineinfile": true,
	"lineinfile": true,
}

copy_modules := {
	"ansible.builtin.copy": true,
	"copy": true,
}

block_modules := {
	"ansible.builtin.blockinfile": true,
	"blockinfile": true,
}

template_modules := {
	"ansible.builtin.template": true,
	"template": true,
}

replace_modules := {
	"ansible.builtin.replace": true,
	"replace": true,
}

assemble_modules := {
	"ansible.builtin.assemble": true,
	"assemble": true,
}

get_url_modules := {
	"ansible.builtin.get_url": true,
	"get_url": true,
}

text_module_path(config, module) = path {
	line_modules[module]
	path := object.get(config, "path", object.get(config, "dest", object.get(config, "destfile", object.get(config, "name", ""))))
} else = path {
	block_modules[module]
	path := object.get(config, "path", object.get(config, "dest", object.get(config, "destfile", object.get(config, "name", ""))))
} else = path {
	replace_modules[module]
	path := object.get(config, "path", object.get(config, "dest", object.get(config, "destfile", object.get(config, "name", ""))))
} else = path {
	copy_modules[module]
	path := object.get(config, "dest", "")
} else = path {
	template_modules[module]
	path := object.get(config, "dest", "")
} else = path {
	assemble_modules[module]
	path := object.get(config, "dest", "")
} else = path {
	get_url_modules[module]
	path := object.get(config, "dest", "")
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	guarded_rhel9(task)
	module := object.keys(task)[_]
	text_modules[module]
	config := task[module]
	is_object(config)
	config_path := text_module_path(config, module)
	is_string(config_path)
	not is_template(config_path)
	is_systemd_manager_path(config_path)
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": "V-257784 RHEL-09-211045 systemd manager directive review",
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review the RHEL 9 CtrlAltDelBurstAction declaration",
		"keyActualValue": sprintf("path=%s; declared setting=%s; task loop=%s. The source fix specifies [Manager] CtrlAltDelBurstAction=none. This review does not resolve sections, drop-in precedence, effective systemd configuration, daemon reload, task execution, host identity or compliance.", [
			config_path,
			text_setting_status(config, module),
			loop_status(task),
		]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	guarded_rhel9(task)
	module := object.keys(task)[_]
	module == "community.general.ini_file"
	config := task[module]
	is_object(config)
	config_path := object.get(config, "path", object.get(config, "dest", ""))
	is_string(config_path)
	not is_template(config_path)
	is_systemd_manager_path(config_path)
	option := object.get(config, "option", "")
	option == "CtrlAltDelBurstAction"
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": "V-257784 RHEL-09-211045 systemd manager directive review",
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review the RHEL 9 CtrlAltDelBurstAction declaration",
		"keyActualValue": sprintf("path=%s; option=%s; section=%s; value=%s; state=%s; task loop=%s. The source fix specifies [Manager] CtrlAltDelBurstAction=none. This review does not resolve drop-in precedence, effective systemd configuration, daemon reload, task execution, host identity or compliance.", [
			config_path,
			option,
			value_status(config, "section"),
			ini_value_status(config),
			field_default_status(config, "state", "present"),
			loop_status(task),
		]),
	}
}

text_setting_status(config, module) = status {
	line_modules[module]
	value := object.get(config, "line", object.get(config, "value", ""))
	is_string(value)
	not is_template(value)
	status := sprintf("literal line=%s", [value])
} else = status {
	line_modules[module]
	has_key(config, "line")
	value := config["line"]
	status := value_status(config, "line")
} else = status {
	line_modules[module]
	has_key(config, "value")
	value := config["value"]
	status := value_status(config, "value")
} else = status {
	line_modules[module]
	has_key(config, "regexp")
	status := sprintf("line not declared; regexp=%s", [value_status(config, "regexp")])
} else = "line/value not declared" {
	line_modules[module]
} else = status {
	copy_modules[module]
	has_key(config, "content")
	value := config["content"]
	is_string(value)
	not is_template(value)
	contains(value, "CtrlAltDelBurstAction")
	status := "literal content identifies CtrlAltDelBurstAction; section/value require review"
} else = status {
	copy_modules[module]
	has_key(config, "content")
	status := value_status(config, "content")
} else = "source file content unknown" {
	copy_modules[module]
} else = status {
	block_modules[module]
	value := object.get(config, "block", object.get(config, "content", ""))
	is_string(value)
	not is_template(value)
	contains(value, "CtrlAltDelBurstAction")
	status := "literal block identifies CtrlAltDelBurstAction; section/value require review"
} else = status {
	block_modules[module]
	has_key(config, "block")
	status := value_status(config, "block")
} else = status {
	block_modules[module]
	has_key(config, "content")
	status := value_status(config, "content")
} else = "block not declared" {
	block_modules[module]
} else = status {
	replace_modules[module]
	regexp := object.get(config, "regexp", "")
	is_string(regexp)
	not is_template(regexp)
	contains(regexp, "CtrlAltDelBurstAction")
	status := sprintf("literal regexp=%s; replacement=%s", [
		regexp,
		replace_value_status(config),
	])
} else = "source fragments and assembled content unknown" {
	assemble_modules[module]
} else = "downloaded content unknown" {
	get_url_modules[module]
} else = "rendered template content unknown" {
	template_modules[module]
}

replace_value_status(config) = status {
	has_key(config, "replace")
	status := value_status(config, "replace")
} else = "not declared; documented default=empty string; not inferred"

ini_value_status(config) = status {
	has_key(config, "value")
	status := value_status(config, "value")
} else = "unknown; values list is not expanded" {
	has_key(config, "values")
} else = "not declared"

guarded_rhel9(task) {
	when := task["when"]
	is_array(when)
	redhat := when[_]
	redhat_condition(redhat)
	major := when[_]
	major9_condition(major)
}

guarded_rhel9(task) {
	when := task["when"]
	is_string(when)
	redhat_major9_condition(when)
}

redhat_condition(value) {
	value == "ansible_distribution == 'RedHat'"
} else {
	value == "ansible_distribution == \"RedHat\""
}

major9_condition(value) {
	value == "ansible_distribution_major_version == '9'"
} else {
	value == "ansible_distribution_major_version == \"9\""
}

redhat_major9_condition(value) {
	value == "ansible_distribution == 'RedHat' and ansible_distribution_major_version == '9'"
} else {
	value == "ansible_distribution == 'RedHat' and ansible_distribution_major_version == \"9\""
} else {
	value == "ansible_distribution == \"RedHat\" and ansible_distribution_major_version == '9'"
} else {
	value == "ansible_distribution == \"RedHat\" and ansible_distribution_major_version == \"9\""
}

is_systemd_manager_path(path) {
	path == "/etc/systemd/system.conf"
} else {
	startswith(path, "/etc/systemd/system.conf.d/")
}

value_status(obj, key) = status {
	has_key(obj, key)
	value := obj[key]
	is_string(value)
	not is_template(value)
	status := sprintf("declared %s", [value])
} else = "unknown" {
	has_key(obj, key)
}

field_default_status(config, field, default_value) = status {
	has_key(config, field)
	status := value_status(config, field)
} else = sprintf("not declared; documented default=%s; not inferred", [default_value])

loop_status(task) = "declared; not expanded" {
	has_key(task, "loop")
} else = "declared; not expanded" {
	has_key(task, "with_items")
} else = "not declared"

has_key(obj, key) {
	is_object(obj)
	object.keys(obj)[_] == key
}

is_template(value) {
	contains(value, "{{")
} else {
	contains(value, "${")
}
