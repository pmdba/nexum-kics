package Cx

import data.generic.ansible as ansible_lib
import data.generic.common as common_lib

kernel_module_controls := {
	"atm": {"control": "V-257804", "version": "RHEL-09-213045"},
	"can": {"control": "V-257805", "version": "RHEL-09-213050"},
	"firewire-core": {"control": "V-257806", "version": "RHEL-09-213055"},
	"sctp": {"control": "V-257807", "version": "RHEL-09-213060"},
	"tipc": {"control": "V-257808", "version": "RHEL-09-213065"},
}

lineinfile_modules := {
	"ansible.builtin.lineinfile": true,
	"lineinfile": true,
}

blockinfile_modules := {
	"ansible.builtin.blockinfile": true,
	"blockinfile": true,
}

replace_modules := {
	"ansible.builtin.replace": true,
	"replace": true,
}

copy_modules := {
	"ansible.builtin.copy": true,
	"copy": true,
}

template_modules := {
	"ansible.builtin.template": true,
	"template": true,
}

assemble_modules := {
	"ansible.builtin.assemble": true,
	"assemble": true,
}

get_url_modules := {
	"ansible.builtin.get_url": true,
	"get_url": true,
}

file_writer_modules := {
	"ansible.builtin.lineinfile": true,
	"lineinfile": true,
	"ansible.builtin.blockinfile": true,
	"blockinfile": true,
	"ansible.builtin.replace": true,
	"replace": true,
	"ansible.builtin.copy": true,
	"copy": true,
	"ansible.builtin.template": true,
	"template": true,
	"ansible.builtin.assemble": true,
	"assemble": true,
	"ansible.builtin.get_url": true,
	"get_url": true,
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	guarded_rhel9(task)
	module := object.keys(file_writer_modules)[_]
	config := task[module]
	target := file_target(config, module)
	is_modprobe_config_path(target)
	control_module := object.keys(kernel_module_controls)[_]
	control := kernel_module_controls[control_module]
	file_candidate(target, control_module, file_content(config, module))
	content_status := file_review_status(config, module, target, control_module)
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s %s kernel module configuration review", [control.control, control.version]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": sprintf("Review the declared modprobe configuration for %s", [control.control]),
		"keyActualValue": sprintf("module=%s; target=%s; file state=%s; %s; task loop=%s. Literal declarations and role options are review signals only; comments, precedence, ISSO exceptions, task execution, loaded-module state and compliance are not evaluated.", [
			control_module,
			target,
			file_state_status(config, module),
			content_status,
			loop_status(task),
		]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	guarded_rhel9(task)
	module := "community.general.kernel_blacklist"
	config := task[module]
	is_object(config)
	control_module := config["name"]
	is_string(control_module)
	not is_template(control_module)
	control := kernel_module_controls[control_module]
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s %s kernel module configuration review", [control.control, control.version]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": sprintf("Review the declared modprobe configuration for %s", [control.control]),
		"keyActualValue": sprintf("module=%s; community.general.kernel_blacklist state=%s; blacklist_file=%s; blacklist-only declaration does not express install %s /bin/false; task loop=%s. A blacklist does not prevent direct module-name loading; task execution, ISSO exceptions and compliance are not evaluated.", [
			control_module,
			role_state_status(config),
			blacklist_file_status(config),
			control_module,
			loop_status(task),
		]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	guarded_rhel9(task)
	module := "community.general.modprobe"
	config := task[module]
	is_object(config)
	control_module := config["name"]
	is_string(control_module)
	not is_template(control_module)
	control := kernel_module_controls[control_module]
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s %s kernel module configuration review", [control.control, control.version]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": sprintf("Review the declared modprobe configuration for %s", [control.control]),
		"keyActualValue": sprintf("module=%s; community.general.modprobe state=%s; persistent=%s; params=%s; persistent removal only comments load/options declarations and does not express install %s /bin/false or blacklist %s; loaded-module state, task execution and compliance are not evaluated; task loop=%s.", [
			control_module,
			role_state_status(config),
			persistent_status(config),
			params_status(config),
			control_module,
			control_module,
			loop_status(task),
		]),
	}
}

file_candidate(target, module, content) {
	specific_module_file(target, module)
} else {
	content_mentions_module(content, module)
}

file_target(config, module) = path {
	lineinfile_modules[module]
	path := object.get(config, "path", object.get(config, "dest", object.get(config, "destfile", object.get(config, "name", ""))))
} else = path {
	blockinfile_modules[module]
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

file_content(config, module) = content {
	lineinfile_modules[module]
	content := object.get(config, "line", object.get(config, "value", null))
} else = content {
	blockinfile_modules[module]
	content := object.get(config, "block", object.get(config, "content", null))
} else = content {
	copy_modules[module]
	content := object.get(config, "content", null)
} else = content {
	replace_modules[module]
	content := object.get(config, "replace", null)
} else = null

is_modprobe_config_path(path) {
	path == "/etc/modprobe.conf"
} else {
	regex.match("^/etc/modprobe[.]d/[^/]+[.]conf$", path)
}

specific_module_file(path, module) {
	path == sprintf("/etc/modprobe.d/%s.conf", [module])
}

content_mentions_module(content, module) {
	is_string(content)
	contains(content, sprintf("install %s", [module]))
} else {
	is_string(content)
	contains(content, sprintf("blacklist %s", [module]))
}

file_review_status(config, module, target, control_module) = status {
	content := file_content(config, module)
	is_string(content)
	not is_template(content)
	install_line := contains(content, sprintf("install %s /bin/false", [control_module]))
	blacklist_line := contains(content, sprintf("blacklist %s", [control_module]))
	status := sprintf("literal fragment install %s /bin/false=%v; blacklist %s=%v; comments, syntax, ordering and other files are not evaluated%s", [
		control_module,
		install_line,
		control_module,
		blacklist_line,
		replace_note(module),
	])
} else = status {
	specific_module_file(target, control_module)
	content := file_content(config, module)
	is_string(content)
	status := sprintf("unknown (templated content for source-specific file; module token is known from the official target path)%s", [replace_note(module)])
} else = status {
	specific_module_file(target, control_module)
	status := sprintf("%s; module token is known from the official target path%s", [unknown_file_content(config, module), replace_note(module)])
} else = status {
	content := file_content(config, module)
	is_string(content)
	is_template(content)
	content_mentions_module(content, control_module)
	status := sprintf("unknown (templated fragment mentions module; resulting directive is not evaluated)%s", [replace_note(module)])
}

unknown_file_content(config, module) = "unknown external copy source content" {
	copy_modules[module]
	not has_key(config, "content")
	has_key(config, "src")
} else = "unknown rendered template content" {
	template_modules[module]
} else = "unknown assembled source content" {
	assemble_modules[module]
} else = "unknown downloaded content" {
	get_url_modules[module]
} else = "unknown replacement value" {
	replace_modules[module]
} else = "unknown (null, non-string, templated or missing content)"

replace_note(module) = "; resulting file content remains unknown" {
	replace_modules[module]
} else = ""

file_state_status(config, module) = status {
	lineinfile_modules[module]
	has_key(config, "state")
	value := config["state"]
	is_string(value)
	not is_template(value)
	status := sprintf("declared %s", [value])
} else = status {
	blockinfile_modules[module]
	has_key(config, "state")
	value := config["state"]
	is_string(value)
	not is_template(value)
	status := sprintf("declared %s", [value])
} else = "unknown (null, non-string or templated state)" {
	lineinfile_modules[module]
	has_key(config, "state")
} else = "unknown (null, non-string or templated state)" {
	blockinfile_modules[module]
	has_key(config, "state")
} else = "not declared; documented default=present; not inferred" {
	lineinfile_modules[module]
} else = "not declared; documented default=present; not inferred" {
	blockinfile_modules[module]
} else = "not applicable"

role_state_status(config) = status {
	has_key(config, "state")
	value := config["state"]
	is_string(value)
	not is_template(value)
	status := sprintf("declared %s", [value])
} else = "unknown (null, non-string or templated state)" {
	has_key(config, "state")
} else = "not declared; documented default=present; not inferred"

blacklist_file_status(config) = status {
	has_key(config, "blacklist_file")
	value := config["blacklist_file"]
	is_string(value)
	not is_template(value)
	status := sprintf("declared %s", [value])
} else = "unknown (null, non-string or templated path)" {
	has_key(config, "blacklist_file")
} else = "not declared; documented default=/etc/modprobe.d/blacklist-ansible.conf; not inferred"

persistent_status(config) = status {
	has_key(config, "persistent")
	value := config["persistent"]
	is_string(value)
	not is_template(value)
	status := sprintf("declared %s", [value])
} else = "unknown (null, non-string or templated value)" {
	has_key(config, "persistent")
} else = "not declared; documented default=disabled; not inferred"

params_status(config) = status {
	has_key(config, "params")
	value := config["params"]
	is_string(value)
	not is_template(value)
	status := sprintf("declared %s", [value])
} else = "unknown (null, non-string or templated value)" {
	has_key(config, "params")
} else = "not declared; documented default empty string; not inferred"

loop_status(task) = "declared; not expanded" {
	has_key(task, "loop")
} else = "declared; not expanded" {
	has_key(task, "with_items")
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

has_key(obj, key) {
	is_object(obj)
	object.keys(obj)[_] == key
}

is_template(value) {
	is_string(value)
	contains(value, "{{")
} else {
	is_string(value)
	contains(value, "${")
}
