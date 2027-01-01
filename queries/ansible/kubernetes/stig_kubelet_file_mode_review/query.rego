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
	"/etc/kubernetes/kubelet.conf": "V-242452",
	"/var/lib/kubelet/config.yaml": "V-242456",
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
	mode_status := field_status(config, "mode")

	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s %s mode review", [control_id, target]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": sprintf("Review the declared file mode for %s; this is not a compliance determination", [control_id]),
		"keyActualValue": sprintf("path=%s; declared mode=%s. Missing mode, module defaults, resulting permissions, host applicability, task execution, and compliance are not inferred.", [target, mode_status]),
	}
}

target_path(config) = object.get(config, "path", object.get(config, "dest", object.get(config, "destfile", object.get(config, "name", ""))))

field_status(config, field) = "not declared; effective mode unknown" {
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
