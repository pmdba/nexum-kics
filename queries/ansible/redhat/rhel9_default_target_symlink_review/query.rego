package Cx

import data.generic.ansible as ansible_lib
import data.generic.common as common_lib

file_modules := {"file", "ansible.builtin.file"}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	guarded_rhel9(task)
	module := file_modules[_]
	config := task[module]
	target := object.get(config, "path", object.get(config, "dest", object.get(config, "name", "")))
	target == "/etc/systemd/system/default.target"
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": "V-257781 RHEL-09-211030 default boot target declaration review",
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review the declared /etc/systemd/system/default.target relationship for V-257781",
		"keyActualValue": sprintf("path=/etc/systemd/system/default.target; state=%s; link target=%s; force=%s; task loop=%s. The source permits an ISSO-approved graphical default; this review does not determine approval, effective systemd configuration, actual boot target, task execution, host identity or compliance.", [
			state_status(config),
			field_status(config, "src"),
			force_status(config),
			loop_status(task),
		]),
	}
}

state_status(config) = status {
	has_key(config, "state")
	value := config["state"]
	is_string(value)
	not is_template(value)
	status := sprintf("declared %s", [value])
} else = "unknown" {
	has_key(config, "state")
} else = "not declared; documented default=current state if path exists, file otherwise; not inferred"

field_status(config, field) = status {
	has_key(config, field)
	value := config[field]
	is_string(value)
	not is_template(value)
	status := sprintf("declared literal %s", [value])
} else = "unknown" {
	has_key(config, field)
} else = "not declared"

force_status(config) = status {
	has_key(config, "force")
	value := config["force"]
	is_boolean(value)
	status := sprintf("declared %v", [value])
} else = "unknown" {
	has_key(config, "force")
} else = "not declared; documented default=false; not inferred"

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
