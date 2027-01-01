package Cx

import data.generic.ansible as ansible_lib
import data.generic.common as common_lib

package_controls := {
	"subscription-manager": {"control": "V-257825", "version": "RHEL-09-215010", "state": "present"},
	"vsftpd": {"control": "V-257826", "version": "RHEL-09-215015", "state": "absent"},
	"sendmail": {"control": "V-257827", "version": "RHEL-09-215020", "state": "absent"},
	"nfs-utils": {"control": "V-257828", "version": "RHEL-09-215025", "state": "absent"},
	"telnet-server": {"control": "V-257831", "version": "RHEL-09-215040", "state": "absent"},
	"gssproxy": {"control": "V-257832", "version": "RHEL-09-215045", "state": "absent"},
	"iprutils": {"control": "V-257833", "version": "RHEL-09-215050", "state": "absent"},
	"tuned": {"control": "V-257834", "version": "RHEL-09-215055", "state": "absent"},
	"openssl-pkcs11": {"control": "V-257838", "version": "RHEL-09-215075", "state": "present"},
	"gnutls-utils": {"control": "V-257839", "version": "RHEL-09-215080", "state": "present"},
	"nss-tools": {"control": "V-257840", "version": "RHEL-09-215085", "state": "present"},
	"rng-tools": {"control": "V-257841", "version": "RHEL-09-215090", "state": "present"},
	"s-nail": {"control": "V-257842", "version": "RHEL-09-215095", "state": "present"},
	"firewalld": {"control": "V-257935", "version": "RHEL-09-251010", "state": "present"},
	"chrony": {"control": "V-257943", "version": "RHEL-09-252010", "state": "present"},
	"libreswan": {"control": "V-257954", "version": "RHEL-09-252065", "state": "present"},
	"openssh-clients": {"control": "V-257980", "version": "RHEL-09-255020", "state": "present"},
	"usbguard": {"control": "V-258035", "version": "RHEL-09-291015", "state": "present"},
	"policycoreutils": {"control": "V-258081", "version": "RHEL-09-431025", "state": "present"},
	"policycoreutils-python-utils": {"control": "V-258082", "version": "RHEL-09-431030", "state": "present"},
	"sudo": {"control": "V-258083", "version": "RHEL-09-432010", "state": "present"},
	"pcsc-lite": {"control": "V-258124", "version": "RHEL-09-611175", "state": "present"},
	"opensc": {"control": "V-258126", "version": "RHEL-09-611185", "state": "present"},
	"aide": {"control": "V-258134", "version": "RHEL-09-651010", "state": "present"},
	"rsyslog": {"control": "V-258140", "version": "RHEL-09-652010", "state": "present"},
	"rsyslog-gnutls": {"control": "V-258141", "version": "RHEL-09-652015", "state": "present"},
	"audit": {"control": "V-258151", "version": "RHEL-09-653010", "state": "present"},
	"audispd-plugins": {"control": "V-258175", "version": "RHEL-09-653130", "state": "present"},
	"crypto-policies": {"control": "V-258234", "version": "RHEL-09-215100", "state": "present"},
	"postfix": {"control": "V-272488", "version": "RHEL-09-215101", "state": "present"},
}

dnf_modules := {"dnf", "ansible.builtin.dnf", "yum", "ansible.builtin.yum"}

package_modules := {
	"dnf",
	"ansible.builtin.dnf",
	"yum",
	"ansible.builtin.yum",
	"package",
	"ansible.builtin.package",
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	guarded_rhel9(task)
	module := package_modules[_]
	config := task[module]
	names := package_names(config, module)
	is_array(names)
	name := names[_]
	is_string(name)
	control := package_controls[name]
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s %s package declaration review", [control.control, control.version]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": sprintf("Review the RHEL 9 package declaration for %s", [control.control]),
		"keyActualValue": sprintf("package=%s; required source direction=%s; declared state=%s; autoremove=%s; task loop=%s. The task has a literal RHEL 9 when guard; it does not establish host identity, task execution, installed state, applicability, exceptions or compliance.", [
			name,
			control.state,
			state_status(config, module),
			value_status(config, "autoremove"),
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

package_names(config, module) = names {
	dnf_modules[module]
	value := object.get(config, "name", object.get(config, "pkg", ""))
	is_array(value)
	names := value
} else = names {
	dnf_modules[module]
	value := object.get(config, "name", object.get(config, "pkg", ""))
	is_string(value)
	names := [value]
} else = names {
	module == "package"
	value := object.get(config, "name", "")
	is_array(value)
	names := value
} else = names {
	module == "package"
	value := object.get(config, "name", "")
	is_string(value)
	names := [value]
} else = names {
	module == "ansible.builtin.package"
	value := object.get(config, "name", "")
	is_array(value)
	names := value
} else = names {
	module == "ansible.builtin.package"
	value := object.get(config, "name", "")
	is_string(value)
	names := [value]
}

state_status(config, module) = status {
	has_key(config, "state")
	value := config["state"]
	is_string(value)
	not is_template(value)
	status := sprintf("declared %s", [value])
} else = "unknown" {
	has_key(config, "state")
} else = "not declared; generic package module requires state" {
	module == "package"
} else = "not declared; generic package module requires state" {
	module == "ansible.builtin.package"
} else = "not declared; dnf default is effectively present unless autoremove=true; not inferred"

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
