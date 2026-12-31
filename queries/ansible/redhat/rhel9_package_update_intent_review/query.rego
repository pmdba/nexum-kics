package Cx

import data.generic.ansible as ansible_lib
import data.generic.common as common_lib

dnf_modules := {
	"ansible.builtin.dnf",
	"dnf",
	"ansible.builtin.yum",
	"yum",
	"ansible.builtin.dnf5",
	"dnf5",
}

package_modules := {
	"ansible.builtin.package",
	"package",
}

update_modules := dnf_modules | package_modules

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	guarded_rhel9(task)
	module := update_modules[_]
	config := task[module]
	update_candidate(config, module)
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": "V-257778 RHEL-09-211015 package update declaration review",
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review the declared RHEL 9 package-update intent for V-257778",
		"keyActualValue": sprintf("packages=%s; state=%s; security=%s; download_only=%s; generic package backend=%s; task loop=%s. This is a declaration review only; it does not establish available updates, installed versions, task execution, host identity, organizational patch frequency, applicability or compliance.", [
			target_status(config, module),
			state_status(config, module),
			security_status(config, module),
			download_only_status(config, module),
			backend_status(config, module),
			loop_status(task),
		]),
	}
}

update_candidate(config, module) {
	has_key(config, "state")
	value := config["state"]
	is_string(value)
	not is_template(value)
	value == "latest"
} else {
	has_key(config, "state")
	value := config["state"]
	is_string(value)
	is_template(value)
	wildcard_target(config, module)
} else {
	has_key(config, "state")
	value := config["state"]
	not is_string(value)
	wildcard_target(config, module)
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

target_status(config, module) = status {
	dnf_modules[module]
	has_key(config, "name")
	value := config["name"]
	is_string(value)
	not is_template(value)
	status := sprintf("declared literal %s", [value])
} else = status {
	dnf_modules[module]
	not has_key(config, "name")
	has_key(config, "pkglist")
	value := config["pkglist"]
	is_string(value)
	not is_template(value)
	status := sprintf("declared pkglist alias %s", [value])
} else = status {
	dnf_modules[module]
	has_key(config, "name")
	is_array(config["name"])
	status := "declared list; elements not expanded"
} else = status {
	dnf_modules[module]
	not has_key(config, "name")
	has_key(config, "pkglist")
	is_array(config["pkglist"])
	status := "declared pkglist alias list; elements not expanded"
} else = "unknown (null, non-string or templated package target)" {
	dnf_modules[module]
	has_key(config, "name")
} else = "unknown (null, non-string or templated pkglist target)" {
	dnf_modules[module]
	not has_key(config, "name")
	has_key(config, "pkglist")
} else = "not declared; documented default=[]; not inferred" {
	dnf_modules[module]
} else = status {
	package_modules[module]
	has_key(config, "name")
	value := config["name"]
	is_string(value)
	not is_template(value)
	status := sprintf("declared literal %s", [value])
} else = "declared list; elements not expanded" {
	package_modules[module]
	has_key(config, "name")
	is_array(config["name"])
} else = "unknown (null, non-string or templated package target)" {
	package_modules[module]
	has_key(config, "name")
} else = "unknown; package name is required by the generic module schema" {
	package_modules[module]
	not has_key(config, "name")
}

state_status(config, module) = status {
	has_key(config, "state")
	value := config["state"]
	is_string(value)
	not is_template(value)
	status := sprintf("declared %s", [value])
} else = "unknown (null, non-string or templated state)" {
	has_key(config, "state")
} else = "not declared; documented default is effective present unless autoremove=true; not inferred" {
	dnf_modules[module]
} else = "not declared; generic package module requires state" {
	package_modules[module]
}

security_status(config, module) = status {
	dnf_modules[module]
	has_key(config, "security")
	value := config["security"]
	is_boolean(value)
	status := sprintf("declared %v", [value])
} else = "unknown (null, non-boolean or templated value)" {
	dnf_modules[module]
	has_key(config, "security")
} else = "not declared; documented default=false; not inferred" {
	dnf_modules[module]
} else = "not exposed by the generic package schema; security scope unknown" {
	package_modules[module]
}

download_only_status(config, module) = status {
	dnf_modules[module]
	has_key(config, "download_only")
	value := config["download_only"]
	is_boolean(value)
	status := sprintf("declared %v", [value])
} else = "unknown (null, non-boolean or templated value)" {
	dnf_modules[module]
	has_key(config, "download_only")
} else = "not declared; documented default=false; not inferred" {
	dnf_modules[module]
} else = "not exposed by the generic package schema" {
	package_modules[module]
}

backend_status(config, module) = status {
	package_modules[module]
	has_key(config, "use")
	value := config["use"]
	is_string(value)
	not is_template(value)
	status := sprintf("declared %s", [value])
} else = "unknown (null, non-string or templated value)" {
	package_modules[module]
	has_key(config, "use")
} else = "not declared; documented default=auto; backend not inferred" {
	package_modules[module]
} else = status {
	dnf_modules[module]
	status := sprintf("explicit module=%s", [module])
}

wildcard_target(config, module) {
	dnf_modules[module]
	has_key(config, "name")
	wildcard_value(config["name"])
} else {
	dnf_modules[module]
	not has_key(config, "name")
	has_key(config, "pkglist")
	wildcard_value(config["pkglist"])
} else {
	package_modules[module]
	has_key(config, "name")
	wildcard_value(config["name"])
}

wildcard_value(value) {
	value == "*"
} else {
	is_array(value)
	value[_] == "*"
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
	is_string(value)
	contains(value, "{{")
} else {
	is_string(value)
	contains(value, "${")
}
