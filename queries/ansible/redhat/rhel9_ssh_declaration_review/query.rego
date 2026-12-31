package Cx

import data.generic.ansible as ansible_lib
import data.generic.common as common_lib

ssh_controls := {
	"Banner": {"control": "V-257981", "version": "RHEL-09-255025", "expected": "/etc/issue"},
	"LogLevel": {"control": "V-257982", "version": "RHEL-09-255030", "expected": "VERBOSE"},
	"PubkeyAuthentication": {"control": "V-257983", "version": "RHEL-09-255035", "expected": "yes"},
	"PermitEmptyPasswords": {"control": "V-257984", "version": "RHEL-09-255040", "expected": "no"},
	"PermitRootLogin": {"control": "V-257985", "version": "RHEL-09-255045", "expected": "no"},
	"UsePAM": {"control": "V-257986", "version": "RHEL-09-255050", "expected": "yes"},
	"HostbasedAuthentication": {"control": "V-257992", "version": "RHEL-09-255080", "expected": "no"},
	"PermitUserEnvironment": {"control": "V-257993", "version": "RHEL-09-255085", "expected": "no"},
	"RekeyLimit": {"control": "V-257994", "version": "RHEL-09-255090", "expected": "1G 1h"},
	"ClientAliveCountMax": {"control": "V-257995", "version": "RHEL-09-255095", "expected": "1"},
	"ClientAliveInterval": {"control": "V-257996", "version": "RHEL-09-255100", "expected": "600"},
	"GSSAPIAuthentication": {"control": "V-258003", "version": "RHEL-09-255135", "expected": "no"},
	"KerberosAuthentication": {"control": "V-258004", "version": "RHEL-09-255140", "expected": "no"},
	"IgnoreRhosts": {"control": "V-258005", "version": "RHEL-09-255145", "expected": "yes"},
	"IgnoreUserKnownHosts": {"control": "V-258006", "version": "RHEL-09-255150", "expected": "yes"},
	"X11forwarding": {"control": "V-258007", "version": "RHEL-09-255155", "expected": "no"},
	"StrictModes": {"control": "V-258008", "version": "RHEL-09-255160", "expected": "yes"},
	"PrintLastLog": {"control": "V-258009", "version": "RHEL-09-255165", "expected": "yes"},
	"X11UseLocalhost": {"control": "V-258011", "version": "RHEL-09-255175", "expected": "yes"},
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	guarded_rhel9(task)
	module := object.keys(task)[_]
	is_supported_ssh_module(module)
	config := task[module]
	is_object(config)
	config_path := ssh_target_path(config, module)
	is_string(config_path)
	not is_template(config_path)
	ssh_config_path(config_path)
	some parameter
	control := ssh_controls[parameter]
	declaration := ssh_directive_declaration(module, config, parameter)
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s %s SSH declaration review", [control.control, control.version]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": sprintf("Review the SSH configuration declaration for %s", [control.control]),
		"keyActualValue": sprintf("path=%s; source-declared expected directive=%s %s; declared=%s. This is text in a guarded task, not effective sshd configuration; Include ordering, other files, task execution, daemon restart, applicability and compliance are not established.", [
			config_path,
			parameter,
			control.expected,
			declaration,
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

ssh_config_path(path) {
	path == "/etc/ssh/sshd_config"
} else {
	startswith(path, "/etc/ssh/sshd_config.d/")
}

is_supported_ssh_module(module) {
	module == "ansible.builtin.lineinfile"
} else {
	module == "lineinfile"
} else {
	module == "ansible.builtin.copy"
} else {
	module == "copy"
} else {
	module == "ansible.builtin.blockinfile"
} else {
	module == "blockinfile"
}

is_blockinfile(module) {
	module == "ansible.builtin.blockinfile"
} else {
	module == "blockinfile"
}

ssh_target_path(config, module) = path {
	is_lineinfile(module)
	path := object.get(config, "path", object.get(config, "dest", object.get(config, "destfile", object.get(config, "name", ""))))
} else = path {
	is_blockinfile(module)
	path := object.get(config, "path", object.get(config, "dest", object.get(config, "destfile", object.get(config, "name", ""))))
} else = path {
	is_copy(module)
	path := object.get(config, "dest", "")
}

ssh_directive_declaration(module, config, parameter) = declaration {
	is_lineinfile(module)
	line := object.get(config, "line", object.get(config, "value", ""))
	is_string(line)
	regex.match(sprintf("^\\s*%s([[:space:]]+|=)", [parameter]), line)
	not is_template(line)
	declaration := sprintf("line/value declared literal %s", [line])
} else = declaration {
	is_lineinfile(module)
	line := object.get(config, "line", object.get(config, "value", ""))
	is_string(line)
	regex.match(sprintf("^\\s*%s([[:space:]]+|=)", [parameter]), line)
	is_template(line)
	declaration := "line/value unknown because the directive value is templated"
} else = declaration {
	is_lineinfile(module)
	regexp := object.get(config, "regexp", "")
	is_string(regexp)
	not is_template(regexp)
	contains(regexp, parameter)
	declaration := "regexp identifies the directive; line/value is not declared"
} else = declaration {
	is_lineinfile(module)
	regexp := object.get(config, "regexp", "")
	is_string(regexp)
	contains(regexp, parameter)
	is_template(regexp)
	declaration := "regexp is unknown because it is templated; line/value is not declared"
} else = declaration {
	is_copy(module)
	content := object.get(config, "content", "")
	is_string(content)
	contains(content, parameter)
	not is_template(content)
	declaration := sprintf("content declares literal text %s", [content])
} else = declaration {
	is_copy(module)
	content := object.get(config, "content", "")
	is_string(content)
	contains(content, parameter)
	is_template(content)
	declaration := "content is unknown because the payload includes a template"
} else = declaration {
	is_blockinfile(module)
	block := object.get(config, "block", "")
	is_string(block)
	contains(block, parameter)
	not is_template(block)
	declaration := sprintf("block declares literal text %s", [block])
} else = declaration {
	is_blockinfile(module)
	block := object.get(config, "block", "")
	is_string(block)
	contains(block, parameter)
	is_template(block)
	declaration := "block is unknown because the payload includes a template"
}

is_lineinfile(module) {
	module == "ansible.builtin.lineinfile"
} else {
	module == "lineinfile"
}

is_copy(module) {
	module == "ansible.builtin.copy"
} else {
	module == "copy"
}

is_blockinfile(module) {
	module == "ansible.builtin.blockinfile"
} else {
	module == "blockinfile"
}

is_template(value) {
	contains(value, "{{")
} else {
	contains(value, "${")
}
