package Cx

import data.generic.ansible as ansible_lib
import data.generic.common as common_lib

modules := {
	"cisco.ios.ios_snmp_server",
	"ios_snmp_server",
	"cisco.nxos.nxos_snmp_server",
	"nxos_snmp_server",
	"arista.eos.eos_snmp_server",
	"eos_snmp_server",
	"junipernetworks.junos.junos_snmp_server",
	"junos_snmp_server",
	"vyos.vyos.vyos_snmp_server",
	"vyos_snmp_server",
}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := modules[_]
	module_config := task[module]
	config := object.get(module_config, "config", {})
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": task_key(task, module),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review declared SNMP user authentication algorithm settings",
		"keyActualValue": sprintf("SNMP user declarations=%s; per-user authentication fields=%v; task loop=%s. NDM V-202111 declaration review only; FIPS validation, crypto-module mode, product applicability, effective SNMP access and deployed state require external evidence. Task loops, dynamic includes, templates and command strings are not expanded.", [
			user_collection_status(config, module),
			algorithm_details(config, module),
			loop_status(task),
		]),
	}
}

user_collection_status(config, module) = status {
	users := user_collection(config, module)
	is_array(users)
	status := sprintf("%d literal entries", [count(users)])
} else = status {
	users := user_collection(config, module)
	is_object(users)
	status := sprintf("%d literal entries", [count(object.keys(users))])
} else = "unknown (null, template or unsupported collection shape)" {
	user_path_present(config, module)
} else = "not declared"

user_collection(config, module) = users {
	direct_users_module(module)
	users := object.get(config, "users", null)
} else = users {
	nxos_module(module)
	users_config := object.get(config, "users", {})
	users := object.get(users_config, "auth", null)
} else = users {
	junos_module(module)
	usm := object.get(config, "usm", {})
	local_engine := object.get(usm, "local_engine", {})
	users := object.get(local_engine, "users", null)
} else = users {
	vyos_module(module)
	trap_target := object.get(config, "trap_target", {})
	users := object.get(trap_target, "users", null)
}

user_path_present(config, module) {
	direct_users_module(module)
	has_key(config, "users")
} else {
	nxos_module(module)
	users_config := object.get(config, "users", {})
	has_key(users_config, "auth")
} else {
	junos_module(module)
	usm := object.get(config, "usm", {})
	local_engine := object.get(usm, "local_engine", {})
	has_key(local_engine, "users")
} else {
	vyos_module(module)
	trap_target := object.get(config, "trap_target", {})
	has_key(trap_target, "users")
}

algorithm_details(config, module) = details {
	users := user_collection(config, module)
	is_array(users)
	details := [user_algorithm(user, module) | user := users[_]]
} else = details {
	users := user_collection(config, module)
	is_object(users)
	details := [user_algorithm(users[name], module) | name := object.keys(users)[_]]
} else = "unknown" {
	user_path_present(config, module)
} else = "not declared"

user_algorithm(user, module) = details {
	ios_nxos_module(module)
	authentication := object.get(user, "authentication", {})
	details := sprintf("algorithm=%s; auth_option=%s", [
		field_status(authentication, "algorithm"),
		field_status(user, "auth_option"),
	])
} else = details {
	eos_module(module)
	auth := object.get(user, "auth", {})
	localized := object.get(user, "localized", {})
	details := sprintf("auth.algorithm=%s; localized.algorithm=%s", [
		field_status(auth, "algorithm"),
		field_status(localized, "algorithm"),
	])
} else = details {
	junos_module(module)
	details := sprintf("authentication_md5=%s; authentication_sha=%s; authentication_none=%s", [
		presence_status(user, "authentication_md5"),
		presence_status(user, "authentication_sha"),
		presence_status(user, "authentication_none"),
	])
} else = details {
	vyos_module(module)
	authentication := object.get(user, "authentication", {})
	details := sprintf("trap-target authentication.type=%s", [field_status(authentication, "type")])
} else = "unknown user entry" {
	not is_object(user)
}

field_status(obj, key) = status {
	has_key(obj, key)
	value := obj[key]
	is_string(value)
	not is_template(value)
	status := sprintf("declared %s", [value])
} else = status {
	has_key(obj, key)
	value := obj[key]
	is_number(value)
	status := sprintf("declared %v", [value])
} else = "unknown" {
	has_key(obj, key)
} else = "not declared"

presence_status(obj, key) = "declared (value withheld)" {
	has_key(obj, key)
	value := obj[key]
	value != null
	not is_string(value)
} else = "declared (value withheld)" {
	has_key(obj, key)
	value := obj[key]
	is_string(value)
	not is_template(value)
} else = "unknown" {
	has_key(obj, key)
} else = "not declared"

has_key(obj, key) {
	is_object(obj)
	object.keys(obj)[_] == key
}

loop_status(task) = "declared; not expanded" {
	has_key(task, "loop")
} else = "declared; not expanded" {
	has_key(task, "with_items")
} else = "not declared"

task_key(task, module) = key {
	name := object.get(task, "name", "")
	is_string(name)
	name != ""
	key := sprintf("name={{%s}}.{{%s}}", [name, module])
} else = key {
	key := sprintf("{{%s}}", [module])
}

direct_users_module(module) {
	module == "cisco.ios.ios_snmp_server"
} else {
	module == "ios_snmp_server"
} else {
	module == "arista.eos.eos_snmp_server"
} else {
	module == "eos_snmp_server"
}

nxos_module(module) {
	module == "cisco.nxos.nxos_snmp_server"
} else {
	module == "nxos_snmp_server"
}

junos_module(module) {
	module == "junipernetworks.junos.junos_snmp_server"
} else {
	module == "junos_snmp_server"
}

vyos_module(module) {
	module == "vyos.vyos.vyos_snmp_server"
} else {
	module == "vyos_snmp_server"
}

ios_nxos_module(module) {
	module == "cisco.ios.ios_snmp_server"
} else {
	module == "ios_snmp_server"
} else {
	module == "cisco.nxos.nxos_snmp_server"
} else {
	module == "nxos_snmp_server"
}

eos_module(module) {
	module == "arista.eos.eos_snmp_server"
} else {
	module == "eos_snmp_server"
}

is_template(value) {
	contains(value, "{{")
} else {
	contains(value, "${")
}
