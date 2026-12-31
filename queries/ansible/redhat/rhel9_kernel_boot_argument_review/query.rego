package Cx

import data.generic.ansible as ansible_lib
import data.generic.common as common_lib

kernel_controls := {
	"V-257792": {"version": "RHEL-09-212035", "parameter": "vsyscall", "value": "none"},
	"V-257793": {"version": "RHEL-09-212040", "parameter": "page_poison", "value": "1"},
	"V-257794": {"version": "RHEL-09-212045", "parameter": "init_on_free", "value": "1"},
	"V-257795": {"version": "RHEL-09-212050", "parameter": "pti", "value": "on"},
	"V-257796": {"version": "RHEL-09-212055", "parameter": "audit", "value": "1"},
}

file_modules := {
	"copy", "ansible.builtin.copy",
	"lineinfile", "ansible.builtin.lineinfile",
	"blockinfile", "ansible.builtin.blockinfile",
	"template", "ansible.builtin.template",
	"assemble", "ansible.builtin.assemble",
	"get_url", "ansible.builtin.get_url",
	"replace", "ansible.builtin.replace",
}

whole_file_modules := {
	"copy", "ansible.builtin.copy",
	"template", "ansible.builtin.template",
	"assemble", "ansible.builtin.assemble",
	"get_url", "ansible.builtin.get_url",
}

line_modules := {"lineinfile", "ansible.builtin.lineinfile"}

role_modules := {
	"include_role", "ansible.builtin.include_role",
	"import_role", "ansible.builtin.import_role",
}

role_names := {
	"redhat.rhel_system_roles.bootloader",
	"linux-system-roles.bootloader",
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	guarded_rhel9(task)
	module := file_modules[_]
	config := task[module]
	target_path(config, module) == "/etc/default/grub"
	control_id := object.keys(kernel_controls)[_]
	control := kernel_controls[control_id]
	file_control_relevant(config, module, control)
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s %s %s boot argument declaration review", [
			control_id,
			control["version"],
			control["parameter"],
		]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": sprintf("Review the declared %s=%s boot argument for %s", [
			control["parameter"],
			control["value"],
			control_id,
		]),
		"keyActualValue": sprintf("path=/etc/default/grub; module state=%s; declared text=%s; task loop=%s. Literal fragments do not establish the complete GRUB configuration, effective boot arguments, task execution, host identity or compliance.", [
			file_state_status(config, module),
			file_value_status(config, module, control),
			loop_status(task),
		]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	guarded_rhel9(task)
	module := role_modules[_]
	role_config := task[module]
	role_name := object.get(role_config, "name", "")
	role_names[_] == role_name
	task_vars := object.get(task, "vars", {})
	has_key(task_vars, "bootloader_settings")
	settings := task_vars["bootloader_settings"]
	control_id := object.keys(kernel_controls)[_]
	control := kernel_controls[control_id]
	role_control_relevant(settings, control)
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s %s %s boot argument declaration review", [
			control_id,
			control["version"],
			control["parameter"],
		]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": sprintf("Review the declared %s=%s boot argument for %s", [
			control["parameter"],
			control["value"],
			control_id,
		]),
		"keyActualValue": sprintf("role=%s; bootloader_settings kernel=%s; option=%s; value=%s; state=%s; task loop=%s. Role input is a declaration only; it does not establish persistent GRUB defaults, effective boot arguments, task execution, host identity or compliance.", [
			role_name,
			kernel_selector_status(settings, control),
			role_option_name_status(settings, control),
			role_value_status(settings, control),
			role_state_status(settings, control),
			loop_status(task),
		]),
	}
}

target_path(config, module) = path {
	module == "copy"
	path := object.get(config, "dest", "")
} else = path {
	module == "ansible.builtin.copy"
	path := object.get(config, "dest", "")
} else = path {
	module == "template"
	path := object.get(config, "dest", "")
} else = path {
	module == "ansible.builtin.template"
	path := object.get(config, "dest", "")
} else = path {
	module == "assemble"
	path := object.get(config, "dest", "")
} else = path {
	module == "ansible.builtin.assemble"
	path := object.get(config, "dest", "")
} else = path {
	module == "get_url"
	path := object.get(config, "dest", "")
} else = path {
	module == "ansible.builtin.get_url"
	path := object.get(config, "dest", "")
} else = path {
	line_modules[module]
	path := object.get(config, "path", object.get(config, "dest", object.get(config, "destfile", object.get(config, "name", ""))))
} else = path {
	module == "blockinfile"
	path := object.get(config, "path", object.get(config, "dest", object.get(config, "destfile", object.get(config, "name", ""))))
} else = path {
	module == "ansible.builtin.blockinfile"
	path := object.get(config, "path", object.get(config, "dest", object.get(config, "destfile", object.get(config, "name", ""))))
} else = path {
	module == "replace"
	path := object.get(config, "path", object.get(config, "dest", object.get(config, "destfile", object.get(config, "name", ""))))
} else = path {
	module == "ansible.builtin.replace"
	path := object.get(config, "path", object.get(config, "dest", object.get(config, "destfile", object.get(config, "name", ""))))
} else = path {
	path := object.get(config, "path", object.get(config, "dest", ""))
}

file_control_relevant(config, module, _) {
	whole_file_modules[module]
}

file_control_relevant(config, module, control) {
	payload := file_payload(config, module)
	is_string(payload)
	contains(payload, "GRUB_CMDLINE_LINUX")
}

file_control_relevant(config, module, control) {
	payload := file_payload(config, module)
	is_string(payload)
	contains(payload, control["parameter"])
}

file_control_relevant(config, module, _) {
	payload := file_payload(config, module)
	is_string(payload)
	is_template(payload)
}

file_control_relevant(config, module, _) {
	file_payload(config, module)
	payload := file_payload(config, module)
	not is_string(payload)
}

file_control_relevant(config, module, _) {
	module == "replace"
	has_key(config, "regexp")
	regexp := config["regexp"]
	is_string(regexp)
	contains(regexp, "GRUB_CMDLINE_LINUX")
}

file_control_relevant(config, module, control) {
	module == "replace"
	has_key(config, "regexp")
	regexp := config["regexp"]
	is_string(regexp)
	contains(regexp, control["parameter"])
}

file_control_relevant(config, module, _) {
	line_modules[module]
	not file_payload(config, module)
	has_key(config, "regexp")
	regexp := config["regexp"]
	is_string(regexp)
	contains(regexp, "GRUB_CMDLINE_LINUX")
}

file_payload(config, module) = value {
	module == "copy"
	has_key(config, "content")
	value := config["content"]
} else = value {
	module == "ansible.builtin.copy"
	has_key(config, "content")
	value := config["content"]
} else = value {
	line_modules[module]
	has_key(config, "line")
	value := config["line"]
} else = value {
	line_modules[module]
	has_key(config, "value")
	value := config["value"]
} else = value {
	module == "blockinfile"
	has_key(config, "block")
	value := config["block"]
} else = value {
	module == "ansible.builtin.blockinfile"
	has_key(config, "block")
	value := config["block"]
} else = value {
	module == "blockinfile"
	has_key(config, "content")
	value := config["content"]
} else = value {
	module == "ansible.builtin.blockinfile"
	has_key(config, "content")
	value := config["content"]
} else = value {
	module == "replace"
	has_key(config, "replace")
	value := config["replace"]
} else = value {
	module == "ansible.builtin.replace"
	has_key(config, "replace")
	value := config["replace"]
}

file_state_status(config, module) = status {
	line_modules[module]
	has_key(config, "state")
	value := config["state"]
	is_string(value)
	not is_template(value)
	status := sprintf("declared %s", [value])
} else = "unknown" {
	line_modules[module]
	has_key(config, "state")
} else = "not declared; documented default=present; not inferred" {
	line_modules[module]
} else = status {
	module == "blockinfile"
	has_key(config, "state")
	value := config["state"]
	is_string(value)
	not is_template(value)
	status := sprintf("declared %s", [value])
} else = "unknown" {
	module == "blockinfile"
	has_key(config, "state")
} else = "not declared; documented default=present; not inferred" {
	module == "blockinfile"
} else = status {
	module == "ansible.builtin.blockinfile"
	has_key(config, "state")
	value := config["state"]
	is_string(value)
	not is_template(value)
	status := sprintf("declared %s", [value])
} else = "unknown" {
	module == "ansible.builtin.blockinfile"
	has_key(config, "state")
} else = "not declared; documented default=present; not inferred" {
	module == "ansible.builtin.blockinfile"
} else = "not applicable" {
	true
}

file_value_status(config, module, control) = status {
	whole_file_modules[module]
	file_payload(config, module)
	payload := file_payload(config, module)
	status := fragment_status(payload, control)
} else = "unknown external, rendered, assembled or downloaded content" {
	whole_file_modules[module]
	not file_payload(config, module)
} else = status {
	file_payload(config, module)
	payload := file_payload(config, module)
	status := fragment_status(payload, control)
} else = "replacement not declared; resulting file content unknown" {
	module == "replace"
} else = "line pattern replacement not declared; resulting file content unknown" {
	line_modules[module]
}

fragment_status(value, control) = status {
	is_string(value)
	not is_template(value)
	contains(value, sprintf("%s=%s", [control["parameter"], control["value"]]))
	status := sprintf("literal text contains %s=%s; comments and shell/GRUB parsing are not evaluated", [
		control["parameter"],
		control["value"],
	])
} else = status {
	is_string(value)
	not is_template(value)
	contains(value, sprintf("%s=", [control["parameter"]]))
	status := sprintf("literal %s assignment text is present; its effective value is not evaluated", [
		control["parameter"],
	])
} else = status {
	is_string(value)
	not is_template(value)
	contains(value, control["parameter"])
	status := sprintf("literal text contains %s; argument syntax and effective value are not evaluated", [
		control["parameter"],
	])
} else = status {
	is_string(value)
	not is_template(value)
	contains(value, "GRUB_CMDLINE_LINUX")
	status := sprintf("literal GRUB_CMDLINE_LINUX text is present; %s was not observed in this fragment", [
		control["parameter"],
	])
} else = "literal fragment does not show this parameter; absence is not asserted" {
	is_string(value)
	not is_template(value)
} else = "unknown (null, non-string or templated content); effective value is not evaluated" {
	not is_string(value)
} else = "unknown templated content; rendered value is not evaluated" {
	is_template(value)
}

role_control_relevant(settings, control) {
	is_string(settings)
	is_template(settings)
}

role_control_relevant(settings, _) {
	not is_array(settings)
}

role_control_relevant(settings, control) {
	is_array(settings)
	entry := settings[_]
	not is_object(entry)
}

role_control_relevant(settings, control) {
	is_array(settings)
	entry := settings[_]
	is_object(entry)
	options := object.get(entry, "options", null)
	is_string(options)
	is_template(options)
}

role_control_relevant(settings, control) {
	is_array(settings)
	entry := settings[_]
	is_object(entry)
	options := object.get(entry, "options", [])
	is_array(options)
	option := options[_]
	is_object(option)
	name := object.get(option, "name", null)
	name == control["parameter"]
}

role_control_relevant(settings, _) {
	is_array(settings)
	entry := settings[_]
	is_object(entry)
	options := object.get(entry, "options", [])
	is_array(options)
	option := options[_]
	is_object(option)
	name := object.get(option, "name", null)
	not is_string(name)
}

role_control_relevant(settings, _) {
	is_array(settings)
	entry := settings[_]
	is_object(entry)
	options := object.get(entry, "options", [])
	not is_array(options)
}

role_control_relevant(settings, control) {
	is_array(settings)
	entry := settings[_]
	is_object(entry)
	has_key(entry, "options")
	options := entry["options"]
	is_array(options)
	option := options[_]
	is_object(option)
	name := object.get(option, "name", null)
	is_string(name)
	is_template(name)
}

role_value_status(settings, control) = status {
	option := matching_role_option(settings, control)
	control["parameter"] == "pti"
	value := option["value"]
	value == "on"
	status := "unknown (KICS does not preserve YAML scalar quoting; role input requires pti value on as a quoted string)"
} else = status {
	option := matching_role_option(settings, control)
	has_key(option, "value")
	value := option["value"]
	is_string(value)
	not is_template(value)
	status := sprintf("declared literal %s", [value])
} else = "unknown (null, non-string or templated value)" {
	option := matching_role_option(settings, control)
	has_key(option, "value")
} else = "not declared; required argument value is unknown" {
	option := matching_role_option(settings, control)
	not has_key(option, "value")
} else = "unknown bootloader_settings value" {
	not matching_role_option(settings, control)
}

role_state_status(settings, control) = status {
	option := matching_role_option(settings, control)
	has_key(option, "state")
	value := option["state"]
	is_string(value)
	not is_template(value)
	status := sprintf("declared %s", [value])
} else = "unknown" {
	option := matching_role_option(settings, control)
	has_key(option, "state")
} else = "not declared; documented default=present; not inferred" {
	matching_role_option(settings, control)
} else = "unknown bootloader_settings state" {
	not matching_role_option(settings, control)
}

role_option_name_status(settings, control) = status {
	matching_role_option(settings, control)
	status := sprintf("declared %s", [control["parameter"]])
} else = "unknown (dynamic or unselected option name)" {
	not matching_role_option(settings, control)
}

matching_role_option(settings, control) = option {
	is_array(settings)
	entry := settings[_]
	is_object(entry)
	options := object.get(entry, "options", [])
	is_array(options)
	option := options[_]
	is_object(option)
	object.get(option, "name", null) == control["parameter"]
}

kernel_selector_status(settings, control) = status {
	option := matching_role_option(settings, control)
	is_array(settings)
	entry := settings[_]
	is_object(entry)
	options := object.get(entry, "options", [])
	is_array(options)
	entry_option := options[_]
	entry_option == option
	has_key(entry, "kernel")
	kernel := entry["kernel"]
	is_string(kernel)
	not is_template(kernel)
	status := sprintf("declared %s", [kernel])
} else = status {
	matching_role_option(settings, control)
	is_array(settings)
	entry := settings[_]
	is_object(entry)
	options := object.get(entry, "options", [])
	is_array(options)
	option := options[_]
	object.get(option, "name", null) == control["parameter"]
	has_key(entry, "kernel")
	kernel := entry["kernel"]
	is_object(kernel)
	selector := object.get(kernel, "path", object.get(kernel, "index", object.get(kernel, "title", "")))
	status := sprintf("declared specific selector %v", [selector])
} else = "unknown (missing, null or dynamic kernel selector)" {
	matching_role_option(settings, control)
} else = "unknown bootloader_settings kernel selector" {
	not matching_role_option(settings, control)
}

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
