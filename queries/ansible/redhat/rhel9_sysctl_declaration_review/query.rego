package Cx

import data.generic.ansible as ansible_lib
import data.generic.common as common_lib

sysctl_controls := {
	"kernel.dmesg_restrict": {"control": "V-257797", "version": "RHEL-09-213010", "expected": "1"},
	"kernel.perf_event_paranoid": {"control": "V-257798", "version": "RHEL-09-213015", "expected": "2"},
	"kernel.kexec_load_disabled": {"control": "V-257799", "version": "RHEL-09-213020", "expected": "1"},
	"kernel.kptr_restrict": {"control": "V-257800", "version": "RHEL-09-213025", "expected": "1"},
	"fs.protected_hardlinks": {"control": "V-257801", "version": "RHEL-09-213030", "expected": "1"},
	"fs.protected_symlinks": {"control": "V-257802", "version": "RHEL-09-213035", "expected": "1"},
	"kernel.core_pattern": {"control": "V-257803", "version": "RHEL-09-213040", "expected": "|/bin/false"},
	"kernel.randomize_va_space": {"control": "V-257809", "version": "RHEL-09-213070", "expected": "2"},
	"kernel.unprivileged_bpf_disabled": {"control": "V-257810", "version": "RHEL-09-213075", "expected": "1"},
	"kernel.yama.ptrace_scope": {"control": "V-257811", "version": "RHEL-09-213080", "expected": "1"},
	"user.max_user_namespaces": {"control": "V-257816", "version": "RHEL-09-213105", "expected": "0"},
	"net.core.bpf_jit_harden": {"control": "V-257942", "version": "RHEL-09-251045", "expected": "2"},
	"net.ipv4.tcp_syncookies": {"control": "V-257957", "version": "RHEL-09-253010", "expected": "1"},
	"net.ipv4.conf.all.accept_redirects": {"control": "V-257958", "version": "RHEL-09-253015", "expected": "0"},
	"net.ipv4.conf.all.accept_source_route": {"control": "V-257959", "version": "RHEL-09-253020", "expected": "0"},
	"net.ipv4.conf.all.log_martians": {"control": "V-257960", "version": "RHEL-09-253025", "expected": "1"},
	"net.ipv4.conf.default.log_martians": {"control": "V-257961", "version": "RHEL-09-253030", "expected": "1"},
	"net.ipv4.conf.all.rp_filter": {"control": "V-257962", "version": "RHEL-09-253035", "expected": "1"},
	"net.ipv4.conf.default.accept_redirects": {"control": "V-257963", "version": "RHEL-09-253040", "expected": "0"},
	"net.ipv4.conf.default.accept_source_route": {"control": "V-257964", "version": "RHEL-09-253045", "expected": "0"},
	"net.ipv4.conf.default.rp_filter": {"control": "V-257965", "version": "RHEL-09-253050", "expected": "1"},
	"net.ipv4.icmp_echo_ignore_broadcasts": {"control": "V-257966", "version": "RHEL-09-253055", "expected": "1"},
	"net.ipv4.icmp_ignore_bogus_error_responses": {"control": "V-257967", "version": "RHEL-09-253060", "expected": "1"},
	"net.ipv4.conf.all.send_redirects": {"control": "V-257968", "version": "RHEL-09-253065", "expected": "0"},
	"net.ipv4.conf.default.send_redirects": {"control": "V-257969", "version": "RHEL-09-253070", "expected": "0"},
	"net.ipv4.conf.all.forwarding": {"control": "V-257970", "version": "RHEL-09-253075", "expected": "0"},
	"net.ipv6.conf.all.accept_ra": {"control": "V-257971", "version": "RHEL-09-254010", "expected": "0"},
	"net.ipv6.conf.all.accept_redirects": {"control": "V-257972", "version": "RHEL-09-254015", "expected": "0"},
	"net.ipv6.conf.all.accept_source_route": {"control": "V-257973", "version": "RHEL-09-254020", "expected": "0"},
	"net.ipv6.conf.all.forwarding": {"control": "V-257974", "version": "RHEL-09-254025", "expected": "0"},
	"net.ipv6.conf.default.accept_ra": {"control": "V-257975", "version": "RHEL-09-254030", "expected": "0"},
	"net.ipv6.conf.default.accept_redirects": {"control": "V-257976", "version": "RHEL-09-254035", "expected": "0"},
	"net.ipv6.conf.default.accept_source_route": {"control": "V-257977", "version": "RHEL-09-254040", "expected": "0"},
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	guarded_rhel9(task)
	config := task["ansible.posix.sysctl"]
	is_object(config)
	key := object.get(config, "name", object.get(config, "key", ""))
	is_string(key)
	control := sysctl_controls[key]
	result := {
		"documentId": doc.id,
		"resourceType": "ansible.posix.sysctl",
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s %s sysctl declaration review", [control.control, control.version]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, ["ansible.posix.sysctl"])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": sprintf("Review the RHEL 9 sysctl declaration for %s", [control.control]),
		"keyActualValue": sprintf("parameter=%s; source-declared expected value=%s; declared value=%s; state=%s; sysctl_file=%s; sysctl_set=%s; reload=%s; task loop=%s. The task has a literal RHEL 9 when guard; it does not establish host identity, task execution, effective kernel state, router applicability, reload or compliance.", [
			key,
			control.expected,
			value_status(config, "value", "val"),
			state_status(config),
			file_status(config),
			default_status(config, "sysctl_set", "false"),
			default_status(config, "reload", "true"),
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

value_status(obj, key, alias) = status {
	has_key(obj, key)
	value := obj[key]
	status := scalar_status(value)
} else = status {
	alias != ""
	has_key(obj, alias)
	value := obj[alias]
	status := scalar_status(value)
} else = "not declared"

scalar_status(value) = status {
	is_string(value)
	not is_template(value)
	status := sprintf("declared %s", [value])
} else = status {
	is_number(value)
	status := sprintf("declared %v", [value])
} else = status {
	is_boolean(value)
	status := sprintf("declared %v", [value])
} else = "unknown"

state_status(config) = status {
	has_key(config, "state")
	value := config["state"]
	status := scalar_status(value)
} else = "not declared; documented default present; not inferred"

default_status(config, key, default_value) = status {
	has_key(config, key)
	status := scalar_status(config[key])
} else = sprintf("not declared; documented default %s; not inferred", [default_value])

file_status(config) = status {
	has_key(config, "sysctl_file")
	value := config["sysctl_file"]
	status := scalar_status(value)
} else = "not declared; documented default /etc/sysctl.conf"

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
