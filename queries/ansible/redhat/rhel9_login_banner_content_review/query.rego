package Cx

import data.generic.ansible as ansible_lib
import data.generic.common as common_lib

banner_modules := {
	"copy",
	"ansible.builtin.copy",
	"lineinfile",
	"ansible.builtin.lineinfile",
	"blockinfile",
	"ansible.builtin.blockinfile",
	"template",
	"ansible.builtin.template",
	"assemble",
	"ansible.builtin.assemble",
	"get_url",
	"ansible.builtin.get_url",
	"replace",
	"ansible.builtin.replace",
}

lineinfile_modules := {"lineinfile", "ansible.builtin.lineinfile"}
blockinfile_modules := {"blockinfile", "ansible.builtin.blockinfile"}
replace_modules := {"replace", "ansible.builtin.replace"}

source_phrases := [
	"You are accessing a U.S. Government (USG) Information System",
	"USG-authorized use only",
	"The USG routinely intercepts and monitors communications",
	"At any time, the USG may inspect and seize data",
	"See User Agreement for details",
]

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	guarded_rhel9(task)
	module := banner_modules[_]
	config := task[module]
	target := target_path(config, module)
	target == "/etc/issue"
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": "V-257779 RHEL-09-211020 CLI login banner content review",
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review the declared /etc/issue login-banner content for V-257779",
		"keyActualValue": sprintf("path=/etc/issue; declared content=%s; task loop=%s. Source-check phrase matches are informational and do not establish exact banner text, file contents, approval, task execution, host identity or compliance.", [
			content_status(config, module),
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
	lineinfile_modules[module]
	path := object.get(config, "path", object.get(config, "dest", object.get(config, "destfile", object.get(config, "name", ""))))
} else = path {
	blockinfile_modules[module]
	path := object.get(config, "path", object.get(config, "dest", object.get(config, "destfile", object.get(config, "name", ""))))
} else = path {
	replace_modules[module]
	path := object.get(config, "path", object.get(config, "dest", object.get(config, "destfile", object.get(config, "name", ""))))
} else = path {
	path := object.get(config, "path", object.get(config, "dest", ""))
}

content_status(config, module) = status {
	module == "copy"
	has_key(config, "content")
	status := text_status(config["content"])
} else = status {
	module == "ansible.builtin.copy"
	has_key(config, "content")
	status := text_status(config["content"])
} else = "source content unknown" {
	module == "copy"
	not has_key(config, "content")
} else = "source content unknown" {
	module == "ansible.builtin.copy"
	not has_key(config, "content")
} else = status {
	module == "lineinfile"
	has_key(config, "line")
	status := text_status(config["line"])
} else = status {
	module == "ansible.builtin.lineinfile"
	has_key(config, "line")
	status := text_status(config["line"])
} else = status {
	module == "lineinfile"
	has_key(config, "value")
	status := text_status(config["value"])
} else = status {
	module == "ansible.builtin.lineinfile"
	has_key(config, "value")
	status := text_status(config["value"])
} else = "not declared" {
	module == "lineinfile"
	not has_key(config, "line")
	not has_key(config, "value")
} else = "not declared" {
	module == "ansible.builtin.lineinfile"
	not has_key(config, "line")
	not has_key(config, "value")
} else = status {
	module == "blockinfile"
	has_key(config, "block")
	status := text_status(config["block"])
} else = status {
	module == "ansible.builtin.blockinfile"
	has_key(config, "block")
	status := text_status(config["block"])
} else = "not declared" {
	module == "blockinfile"
	not has_key(config, "block")
} else = "not declared" {
	module == "ansible.builtin.blockinfile"
	not has_key(config, "block")
} else = status {
	module == "replace"
	has_key(config, "replace")
	status := replacement_status(config["replace"])
} else = status {
	module == "ansible.builtin.replace"
	has_key(config, "replace")
	status := replacement_status(config["replace"])
} else = "replacement not declared; resulting file content unknown" {
	module == "replace"
	not has_key(config, "replace")
} else = "replacement not declared; resulting file content unknown" {
	module == "ansible.builtin.replace"
	not has_key(config, "replace")
} else = "rendered template content unknown" {
	module == "template"
} else = "rendered template content unknown" {
	module == "ansible.builtin.template"
} else = "assembled source content unknown" {
	module == "assemble"
} else = "assembled source content unknown" {
	module == "ansible.builtin.assemble"
} else = "downloaded content unknown" {
	module == "get_url"
} else = "downloaded content unknown" {
	module == "ansible.builtin.get_url"
}

text_status(value) = status {
	is_string(value)
	not is_template(value)
	matches := [phrase | phrase := source_phrases[_]; contains(value, phrase)]
	status := sprintf("literal text contains %d of %d source-check phrases; exact text not established", [
		count(matches),
		count(source_phrases),
	])
} else = "unknown"

replacement_status(value) = status {
	is_string(value)
	not is_template(value)
	matches := [phrase | phrase := source_phrases[_]; contains(value, phrase)]
	status := sprintf("literal replacement contains %d of %d source-check phrases; resulting file content unknown", [
		count(matches),
		count(source_phrases),
	])
} else = "unknown replacement; resulting file content unknown"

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
