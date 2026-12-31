package Cx

import data.generic.ansible as ansible_lib
import data.generic.common as common_lib

account_controls := {
	"PASS_MAX_DAYS": {"control": "V-258041", "version": "RHEL-09-411010", "expected": "180", "path": "/etc/login.defs"},
	"deny": {"control": "V-258054", "version": "RHEL-09-411075", "expected": "3", "path": "/etc/security/faillock.conf"},
	"even_deny_root": {"control": "V-258055", "version": "RHEL-09-411080", "expected": "", "path": "/etc/security/faillock.conf"},
	"fail_interval": {"control": "V-258056", "version": "RHEL-09-411085", "expected": "900", "path": "/etc/security/faillock.conf"},
	"unlock_time": {"control": "V-258057", "version": "RHEL-09-411090", "expected": "0", "path": "/etc/security/faillock.conf"},
	"dir": {"control": "V-258060", "version": "RHEL-09-411105", "expected": "/var/log/faillock", "path": "/etc/security/faillock.conf"},
	"audit": {"control": "V-258070", "version": "RHEL-09-412045", "expected": "", "path": "/etc/security/faillock.conf"},
	"lcredit": {"control": "V-258102", "version": "RHEL-09-611065", "expected": "-1", "path": "/etc/security/pwquality.conf.d"},
	"dcredit": {"control": "V-258103", "version": "RHEL-09-611070", "expected": "-1", "path": "/etc/security/pwquality.conf.d"},
	"PASS_MIN_DAYS": {"control": "V-258104", "version": "RHEL-09-611075", "expected": "1", "path": "/etc/login.defs"},
	"minlen": {"control": "V-258107", "version": "RHEL-09-611090", "expected": "15", "path": "/etc/security/pwquality.conf.d"},
	"ocredit": {"control": "V-258109", "version": "RHEL-09-611100", "expected": "-1", "path": "/etc/security/pwquality.conf.d"},
	"ucredit": {"control": "V-258111", "version": "RHEL-09-611110", "expected": "-1", "path": "/etc/security/pwquality.conf.d"},
	"difok": {"control": "V-258112", "version": "RHEL-09-611115", "expected": "8", "path": "/etc/security/pwquality.conf.d"},
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	guarded_rhel9(task)
	module := object.keys(task)[_]
	is_supported_account_module(module)
	config := task[module]
	is_object(config)
	config_path := account_target_path(config, module)
	is_string(config_path)
	not is_template(config_path)
	some parameter
	control := account_controls[parameter]
	account_config_path(control.path, config_path)
	declaration := account_directive_declaration(module, config, parameter)
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s %s account policy declaration review", [control.control, control.version]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": sprintf("Review the account policy declaration for %s", [control.control]),
		"keyActualValue": sprintf("path=%s; source-declared expected setting=%s%s; declared=%s. This is guarded configuration text only; authselect/PAM activation, merged-file precedence, task execution, centralized-account applicability and compliance are not established.", [
			config_path,
			parameter,
			expected_suffix(control.expected),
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

is_supported_account_module(module) {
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

account_target_path(config, module) = path {
	is_lineinfile(module)
	path := object.get(config, "path", object.get(config, "dest", object.get(config, "destfile", object.get(config, "name", ""))))
} else = path {
	is_blockinfile(module)
	path := object.get(config, "path", object.get(config, "dest", object.get(config, "destfile", object.get(config, "name", ""))))
} else = path {
	is_copy(module)
	path := object.get(config, "dest", "")
}

account_config_path(expected, path) {
	expected == path
} else {
	expected == "/etc/security/pwquality.conf.d"
	path == "/etc/security/pwquality.conf"
} else {
	expected == "/etc/security/pwquality.conf.d"
	startswith(path, "/etc/security/pwquality.conf.d/")
}

expected_suffix(value) = suffix {
	value != ""
	suffix := sprintf(" %s", [value])
} else = ""

account_directive_declaration(module, config, parameter) = declaration {
	is_lineinfile(module)
	line := object.get(config, "line", object.get(config, "value", ""))
	is_string(line)
	regex.match(sprintf("^\\s*%s([[:space:]]+|=|$)", [parameter]), line)
	not is_template(line)
	declaration := sprintf("line/value declared literal %s", [line])
} else = declaration {
	is_lineinfile(module)
	line := object.get(config, "line", object.get(config, "value", ""))
	is_string(line)
	regex.match(sprintf("^\\s*%s([[:space:]]+|=|$)", [parameter]), line)
	is_template(line)
	declaration := "line/value unknown because the setting value is templated"
} else = declaration {
	is_lineinfile(module)
	regexp := object.get(config, "regexp", "")
	is_string(regexp)
	contains(regexp, parameter)
	declaration := "regexp identifies the setting; line/value is not declared"
} else = declaration {
	is_copy(module)
	content := object.get(config, "content", "")
	is_string(content)
	regex.match(sprintf("(?m)^\\s*%s([[:space:]]+|=|$)", [parameter]), content)
	not is_template(content)
	declaration := sprintf("content declares literal text %s", [content])
} else = declaration {
	is_copy(module)
	content := object.get(config, "content", "")
	is_string(content)
	regex.match(sprintf("(?m)^\\s*%s([[:space:]]+|=|$)", [parameter]), content)
	is_template(content)
	declaration := "content is unknown because the payload includes a template"
} else = declaration {
	is_blockinfile(module)
	block := object.get(config, "block", "")
	is_string(block)
	regex.match(sprintf("(?m)^\\s*%s([[:space:]]+|=|$)", [parameter]), block)
	not is_template(block)
	declaration := sprintf("block declares literal text %s", [block])
} else = declaration {
	is_blockinfile(module)
	block := object.get(config, "block", "")
	is_string(block)
	regex.match(sprintf("(?m)^\\s*%s([[:space:]]+|=|$)", [parameter]), block)
	is_template(block)
	declaration := "block is unknown because the payload includes a template"
}

is_template(value) {
	contains(value, "{{")
} else {
	contains(value, "${")
}
