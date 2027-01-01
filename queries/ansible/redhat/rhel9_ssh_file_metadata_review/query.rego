package Cx

import data.generic.ansible as ansible_lib
import data.generic.common as common_lib

ssh_file_controls := {
	"V-257997": {"version": "RHEL-09-255105", "field": "group", "expected": "root", "scope": "ssh_config"},
	"V-257998": {"version": "RHEL-09-255110", "field": "owner", "expected": "root", "scope": "ssh_config"},
	"V-258000": {"version": "RHEL-09-255120", "field": "mode", "expected": "0600 or more restrictive", "scope": "private_key"},
	"V-258001": {"version": "RHEL-09-255125", "field": "mode", "expected": "0644 or more restrictive", "scope": "public_key"},
}

ssh_private_key_paths := {
	"/etc/ssh/ssh_host_dsa_key": true,
	"/etc/ssh/ssh_host_ecdsa_key": true,
	"/etc/ssh/ssh_host_ed25519_key": true,
	"/etc/ssh/ssh_host_rsa_key": true,
}

ssh_public_key_paths := {
	"/etc/ssh/ssh_host_dsa_key.pub": true,
	"/etc/ssh/ssh_host_ecdsa_key.pub": true,
	"/etc/ssh/ssh_host_ed25519_key.pub": true,
	"/etc/ssh/ssh_host_rsa_key.pub": true,
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	guarded_rhel9(task)
	module := object.keys(task)[_]
	is_metadata_module(module)
	config := task[module]
	is_object(config)
	config_path := metadata_target_path(config, module)
	is_string(config_path)
	not is_template(config_path)
	some control_id
	control := ssh_file_controls[control_id]
	ssh_file_path(control.scope, config_path)
	value := field_status(config, control.field)
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s %s SSH file metadata review", [control_id, control.version]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": sprintf("Review the SSH file %s declaration for %s", [control.field, control_id]),
		"keyActualValue": sprintf("path=%s; declared %s=%s; %s; task loop=%s. The module declaration does not prove resulting file metadata, file identity/existence, complete wildcard coverage, task execution or compliance.", [
			config_path,
			control.field,
			value,
			recurse_review(module, config),
			loop_status(task),
		]),
	}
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

is_metadata_module(module) {
	module == "ansible.builtin.file"
} else {
	module == "file"
} else {
	module == "ansible.builtin.copy"
} else {
	module == "copy"
} else {
	module == "ansible.builtin.template"
} else {
	module == "template"
} else {
	module == "ansible.builtin.assemble"
} else {
	module == "assemble"
} else {
	module == "ansible.builtin.get_url"
} else {
	module == "get_url"
} else {
	module == "ansible.builtin.lineinfile"
} else {
	module == "lineinfile"
} else {
	module == "ansible.builtin.blockinfile"
} else {
	module == "blockinfile"
}

metadata_target_path(config, module) = path {
	is_file_module(module)
	path := object.get(config, "path", object.get(config, "dest", object.get(config, "name", "")))
} else = path {
	module == "ansible.builtin.lineinfile"
	path := object.get(config, "path", object.get(config, "dest", object.get(config, "destfile", object.get(config, "name", ""))))
} else = path {
	module == "lineinfile"
	path := object.get(config, "path", object.get(config, "dest", object.get(config, "destfile", object.get(config, "name", ""))))
} else = path {
	module == "ansible.builtin.blockinfile"
	path := object.get(config, "path", object.get(config, "dest", object.get(config, "destfile", object.get(config, "name", ""))))
} else = path {
	module == "blockinfile"
	path := object.get(config, "path", object.get(config, "dest", object.get(config, "destfile", object.get(config, "name", ""))))
} else = path {
	path := object.get(config, "dest", "")
}

recurse_review(module, config) = status {
	is_file_module(module)
	status := sprintf("documented recurse default=false; declared recurse=%s", [
		field_default_status(config, "recurse", "false"),
	])
} else = "recurse not applicable"

is_file_module(module) {
	module == "ansible.builtin.file"
} else {
	module == "file"
}

ssh_file_path(scope, path) {
	scope == "ssh_config"
	path == "/etc/ssh/sshd_config"
} else {
	scope == "ssh_config"
	path == "/etc/ssh/sshd_config.d"
} else {
	scope == "ssh_config"
	startswith(path, "/etc/ssh/sshd_config.d/")
} else {
	scope == "private_key"
	ssh_private_key_paths[path]
} else {
	scope == "public_key"
	ssh_public_key_paths[path]
}

field_status(config, field) = status {
	not has_key(config, field)
	status := "not declared"
} else = status {
	value := config[field]
	is_string(value)
	not is_template(value)
	status := sprintf("declared %s", [value])
} else = "unknown" {
	value := config[field]
	is_string(value)
	is_template(value)
} else = status {
	value := config[field]
	is_number(value)
	status := sprintf("declared %v", [value])
} else = status {
	value := config[field]
	is_boolean(value)
	status := sprintf("declared %v", [value])
} else = "unknown"

field_default_status(config, field, default_value) = status {
	has_key(config, field)
	status := field_status(config, field)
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
