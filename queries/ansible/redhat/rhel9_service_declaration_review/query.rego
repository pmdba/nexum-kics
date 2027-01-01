package Cx

import data.generic.ansible as ansible_lib
import data.generic.common as common_lib

service_controls := {
	"systemd-journald": {"control": "V-257783", "version": "RHEL-09-211040"},
	"rngd": {"control": "V-257782", "version": "RHEL-09-211035"},
	"ctrl-alt-del.target": {"control": "V-257785", "version": "RHEL-09-211050"},
	"debug-shell.service": {"control": "V-257786", "version": "RHEL-09-211055"},
	"kdump": {"control": "V-257818", "version": "RHEL-09-213115"},
	"firewalld": {"control": "V-257936", "version": "RHEL-09-251015"},
	"chronyd": {"control": "V-257944", "version": "RHEL-09-252015"},
	"usbguard": {"control": "V-258036", "version": "RHEL-09-291020"},
	"auditd": {"control": "V-258152", "version": "RHEL-09-653015"},
	"auditd.service": {"control": "V-258152", "version": "RHEL-09-653015"},
	"autofs": {"control": "V-257849", "version": "RHEL-09-231040"},
	"autofs.service": {"control": "V-257849", "version": "RHEL-09-231040"},
}

service_modules := {
	"service",
	"ansible.builtin.service",
	"systemd_service",
	"ansible.builtin.systemd_service",
	"systemd",
	"ansible.builtin.systemd",
}

copy_modules := {"copy", "ansible.builtin.copy"}

line_modules := {"lineinfile", "ansible.builtin.lineinfile"}

file_modules := {
	"copy",
	"ansible.builtin.copy",
	"lineinfile",
	"ansible.builtin.lineinfile",
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	guarded_rhel9(task)
	module := service_modules[_]
	config := task[module]
	name := object.get(config, "name", object.get(config, "unit", object.get(config, "service", "")))
	control := service_controls[name]
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s %s service declaration review", [control.control, control.version]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": sprintf("Review the RHEL 9 service declaration for %s", [control.control]),
		"keyActualValue": sprintf("service=%s; state=%s; enabled=%s; masked=%s; task loop=%s. The task has a literal RHEL 9 when guard; it does not establish host identity, task execution, effective service state, applicability, exceptions or compliance. Terraform is not evaluated.", [
			name,
			value_status(config, "state"),
			value_status(config, "enabled"),
			value_status(config, "masked"),
			loop_status(task),
		]),
	}
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	guarded_rhel9(task)
	module := file_modules[_]
	config := task[module]
	file_path := object.get(config, "dest", object.get(config, "path", ""))
	is_bluetooth_file_candidate(config, module, file_path)
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": "V-258039 RHEL-09-291035 Bluetooth module configuration review",
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review the RHEL 9 Bluetooth module configuration declaration",
		"keyActualValue": sprintf("path=%s; declared configuration=%s. The task has a literal RHEL 9 when guard; it does not establish host identity, task execution, effective modprobe policy, reboot, an approved exception or compliance. Templates and Terraform guest commands are not evaluated.", [
			file_path,
			bluetooth_payload_status(config, module),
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

is_bluetooth_file_candidate(config, module, file_path) {
	file_path == "/etc/modprobe.conf"
} else {
	file_path == "/etc/modprobe.d/bluetooth.conf"
} else {
	startswith(file_path, "/etc/modprobe.d/")
	literal_payload_mentions_bluetooth(config, module)
}

literal_payload_mentions_bluetooth(config, module) {
	copy_modules[module]
	value := object.get(config, "content", "")
	is_string(value)
	not is_template(value)
	contains(value, "bluetooth")
} else {
	line_modules[module]
	value := object.get(config, "line", object.get(config, "value", ""))
	is_string(value)
	not is_template(value)
	contains(value, "bluetooth")
}

bluetooth_payload_status(config, module) = status {
	copy_modules[module]
	has_key(config, "content")
	value := object.get(config, "content", "")
	is_string(value)
	not is_template(value)
	contains(value, "install bluetooth /bin/false")
	contains(value, "blacklist bluetooth")
	status := "literal content includes both required directives"
} else = status {
	copy_modules[module]
	has_key(config, "content")
	value := object.get(config, "content", "")
	is_string(value)
	not is_template(value)
	status := "literal content declared; directive coverage requires review"
} else = "source file content unknown" {
	copy_modules[module]
	not has_key(config, "content")
} else = status {
	line_modules[module]
	value := object.get(config, "line", object.get(config, "value", ""))
	is_string(value)
	not is_template(value)
	contains(value, "install bluetooth /bin/false")
	status := "literal install directive declared"
} else = status {
	line_modules[module]
	value := object.get(config, "line", object.get(config, "value", ""))
	is_string(value)
	not is_template(value)
	contains(value, "blacklist bluetooth")
	status := "literal blacklist directive declared"
} else = status {
	line_modules[module]
	value := object.get(config, "line", object.get(config, "value", ""))
	is_string(value)
	not is_template(value)
	status := "literal line declared; directive coverage requires review"
} else = status {
	has_key(config, "content")
	status := value_status(config, "content")
} else = status {
	has_key(config, "line")
	status := value_status(config, "line")
} else = status {
	has_key(config, "value")
	status := value_status(config, "value")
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
