package Cx

import data.generic.ansible as ansible_lib
import data.generic.common as common_lib

metadata_modules := {
	"file",
	"ansible.builtin.file",
	"copy",
	"ansible.builtin.copy",
	"template",
	"ansible.builtin.template",
	"assemble",
	"ansible.builtin.assemble",
	"get_url",
	"ansible.builtin.get_url",
	"lineinfile",
	"ansible.builtin.lineinfile",
	"blockinfile",
	"ansible.builtin.blockinfile",
}

control_by_path := {
	"/etc/kubernetes/kubelet.conf": "V-242453",
	"/var/lib/kubelet/config.yaml": "V-242457",
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := metadata_modules[_]
	config := task[module]
	is_object(config)
	target := target_path(config)
	is_string(target)
	control_id := control_by_path[target]
	owner_status := field_status(config, "owner")
	group_status := field_status(config, "group")

	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s %s owner/group review", [control_id, target]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": sprintf("Review the declared owner and group for %s; this is not a compliance determination", [control_id]),
		"keyActualValue": sprintf("path=%s; declared owner=%s; declared group=%s. Host applicability, resulting file metadata, task execution, and compliance are not established.", [target, owner_status, group_status]),
	}
}

target_path(config) = object.get(config, "path", object.get(config, "dest", object.get(config, "destfile", object.get(config, "name", ""))))

field_status(config, field) = "not declared; effective value unknown" {
	not has_key(config, field)
} else = "unknown" {
	value := config[field]
	is_string(value)
	is_template(value)
} else = sprintf("declared %s", [value]) {
	value := config[field]
	is_string(value)
	not is_template(value)
} else = sprintf("declared %v", [value]) {
	value := config[field]
	is_number(value)
} else = sprintf("declared %v", [value]) {
	value := config[field]
	is_boolean(value)
} else = "unknown" {
	true
}

has_key(obj, key) {
	is_object(obj)
	object.keys(obj)[_] == key
}

is_template(value) {
	contains(value, "{{")
} else {
	contains(value, "${")
}
