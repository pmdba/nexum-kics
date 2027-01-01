package Cx

import data.generic.ansible as ansible_lib
import data.generic.common as common_lib

controls := [
	{"path": "/tmp", "control": "V-257844", "version": "RHEL-09-231015", "option": ""},
	{"path": "/var", "control": "V-257845", "version": "RHEL-09-231020", "option": ""},
	{"path": "/var/log", "control": "V-257846", "version": "RHEL-09-231025", "option": ""},
	{"path": "/var/tmp", "control": "V-257848", "version": "RHEL-09-231035", "option": ""},
	{"path": "/home", "control": "V-257850", "version": "RHEL-09-231045", "option": "nodev", "opposite": "dev"},
	{"path": "/home", "control": "V-257851", "version": "RHEL-09-231050", "option": "nosuid", "opposite": "suid"},
	{"path": "/home", "control": "V-257852", "version": "RHEL-09-231055", "option": "noexec", "opposite": "exec"},
	{"path": "NFS", "control": "V-257854", "version": "RHEL-09-231065", "option": "nodev", "opposite": "dev"},
	{"path": "NFS", "control": "V-257855", "version": "RHEL-09-231070", "option": "noexec", "opposite": "exec"},
	{"path": "NFS", "control": "V-257856", "version": "RHEL-09-231075", "option": "nosuid", "opposite": "suid"},
	{"path": "/boot", "control": "V-257860", "version": "RHEL-09-231095", "option": "nodev", "opposite": "dev"},
	{"path": "/boot", "control": "V-257861", "version": "RHEL-09-231100", "option": "nosuid", "opposite": "suid"},
	{"path": "/boot/efi", "control": "V-257862", "version": "RHEL-09-231105", "option": "nosuid", "opposite": "suid"},
	{"path": "/dev/shm", "control": "V-257863", "version": "RHEL-09-231110", "option": "nodev", "opposite": "dev"},
	{"path": "/dev/shm", "control": "V-257864", "version": "RHEL-09-231115", "option": "noexec", "opposite": "exec"},
	{"path": "/dev/shm", "control": "V-257865", "version": "RHEL-09-231120", "option": "nosuid", "opposite": "suid"},
	{"path": "/tmp", "control": "V-257866", "version": "RHEL-09-231125", "option": "nodev", "opposite": "dev"},
	{"path": "/tmp", "control": "V-257867", "version": "RHEL-09-231130", "option": "noexec", "opposite": "exec"},
	{"path": "/tmp", "control": "V-257868", "version": "RHEL-09-231135", "option": "nosuid", "opposite": "suid"},
	{"path": "/var", "control": "V-257869", "version": "RHEL-09-231140", "option": "nodev", "opposite": "dev"},
	{"path": "/var/log", "control": "V-257870", "version": "RHEL-09-231145", "option": "nodev", "opposite": "dev"},
	{"path": "/var/log", "control": "V-257871", "version": "RHEL-09-231150", "option": "noexec", "opposite": "exec"},
	{"path": "/var/log", "control": "V-257872", "version": "RHEL-09-231155", "option": "nosuid", "opposite": "suid"},
	{"path": "/var/log/audit", "control": "V-257873", "version": "RHEL-09-231160", "option": "nodev", "opposite": "dev"},
	{"path": "/var/log/audit", "control": "V-257874", "version": "RHEL-09-231165", "option": "noexec", "opposite": "exec"},
	{"path": "/var/log/audit", "control": "V-257875", "version": "RHEL-09-231170", "option": "nosuid", "opposite": "suid"},
	{"path": "/var/tmp", "control": "V-257876", "version": "RHEL-09-231175", "option": "nodev", "opposite": "dev"},
	{"path": "/var/tmp", "control": "V-257877", "version": "RHEL-09-231180", "option": "noexec", "opposite": "exec"},
	{"path": "/var/tmp", "control": "V-257878", "version": "RHEL-09-231185", "option": "nosuid", "opposite": "suid"},
]

valid_states := {"present", "mounted", "ephemeral", "remounted", "absent", "absent_from_fstab", "unmounted"}
removal_states := {"absent", "absent_from_fstab", "unmounted"}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	guarded_rhel9(task)
	config := task["ansible.posix.mount"]
	is_object(config)
	control := controls[_]
	matches_control(config, control)
	result := {
		"documentId": doc.id,
		"resourceType": "ansible.posix.mount",
		"resourceName": control.control,
		"searchKey": sprintf("%s %s mount declaration review", [control.control, control.version]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, ["ansible.posix.mount"])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": sprintf("Review the RHEL 9 mount declaration for %s", [control.control]),
		"keyActualValue": sprintf("target=%s; required option=%s; option declaration=%s; state=%s; fstab=%s; task loop=%s. The task has a literal RHEL 9 when guard; it does not establish host identity, task execution, effective mounts or options, filesystem separation, applicability or compliance.", [
			control.path,
			option_name(control),
			option_status(config, control),
			state_status(config),
			fstab_status(config),
			loop_status(task),
		]),
	}
}

matches_control(config, control) {
	control.path != "NFS"
	mount_path(config) == control.path
} else {
	control.path == "NFS"
	object.get(config, "fstype", null) == "nfs"
} else {
	control.path == "NFS"
	object.get(config, "fstype", null) == "nfs4"
}

mount_path(config) = null {
	has_key(config, "path")
	has_key(config, "name")
	config.path != config.name
} else = value {
	has_key(config, "path")
	value := config.path
} else = value {
	value := object.get(config, "name", null)
}

option_name(control) = "not applicable" {
	control.option == ""
} else = control.option

option_status(config, control) = "not evaluated for filesystem declaration" {
	control.option == ""
} else = "not applicable to declared removal or unmount" {
	state := object.get(config, "state", null)
	removal_states[state]
} else = "unknown" {
	value := object.get(config, "opts", null)
	not is_string(value)
} else = "unknown" {
	value := config.opts
	is_template(value)
} else = "both option and opposite declared" {
	tokens := option_tokens(config.opts)
	tokens[control.option]
	tokens[control.opposite]
} else = "option declared" {
	tokens := option_tokens(config.opts)
	tokens[control.option]
} else = "opposite declared" {
	tokens := option_tokens(config.opts)
	tokens[control.opposite]
} else = "option not declared" {
	true
}

option_tokens(value) = tokens {
	tokens := {trim_space(token) | token := split(value, ",")[_]}
}

state_status(config) = sprintf("declared %s", [state]) {
	state := object.get(config, "state", null)
	valid_states[state]
} else = "unknown"

fstab_status(config) = "ignored for ephemeral state" {
	object.get(config, "state", null) == "ephemeral"
} else = "not declared" {
	not has_key(config, "fstab")
} else = "declared /etc/fstab" {
	config.fstab == "/etc/fstab"
} else = "unknown" {
	value := config.fstab
	not is_string(value)
} else = "unknown" {
	is_template(config.fstab)
} else = "declared alternate file" {
	true
}

loop_status(task) = "declared; not expanded" {
	has_key(task, "loop")
} else = "declared; not expanded" {
	key := object.keys(task)[_]
	startswith(key, "with_")
} else = "not declared"

guarded_rhel9(task) {
	when := task.when
	is_array(when)
	redhat := when[_]
	redhat_condition(redhat)
	major := when[_]
	major9_condition(major)
}

guarded_rhel9(task) {
	when := task.when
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
	contains(value, "{{")
} else {
	contains(value, "{%")
} else {
	contains(value, "${")
}
