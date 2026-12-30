package Cx

import data.generic.ansible as ansible_lib
import data.generic.common as common_lib

modules := {"amazon.aws.ec2_vpc_route_table", "ec2_vpc_route_table"}

CxPolicy[result] {
	doc := input.document[i]
	task := ansible_lib.tasks[doc.id][_]
	walk(doc.playbooks, [path, task])
	module := modules[_]
	config := task[module]
	object.get(config, "state", "present") != "absent"
	routes := object.get(config, "routes", null)
	is_array(routes)
	route := routes[index]
	is_object(route)
	internet_gateway(object.get(route, "gateway_id", null))
	destination := destination_status(route)
	destination != "other"
	result := {
		"documentId": doc.id,
		"resourceType": module,
		"resourceName": object.get(task, "name", ""),
		"searchKey": sprintf("%s.routes[%d]", [search_key(task, module), index]),
		"searchLine": common_lib.build_search_line(array.concat(["playbooks"], array.concat(path, [module, "routes", index])), []),
		"issueType": "IncorrectValue",
		"keyExpectedValue": "Review internet route applicability and security-stack traversal",
		"keyActualValue": sprintf("Internet gateway target=declared; destination=%s; task state=%v. Application scope, effective routing and CAP/VDSS traversal require review.", [destination, object.get(config, "state", "present")]),
	}
}

search_key(task, module) = key {
	name := object.get(task, "name", "")
	is_string(name)
	name != ""
	key := sprintf("name={{%s}}.{{%s}}", [name, module])
} else = key {
	key := sprintf("{{%s}}", [module])
}

internet_gateway(value) {
	is_string(value)
	lower(value) == "igw"
} {
	is_string(value)
	regex.match("^igw-([0-9a-f]{8}|[0-9a-f]{17})$", value)
}

destination_status(route) = "default IPv4" {
	value := object.get(route, "dest", null)
	is_string(value)
	net.cidr_is_valid(value)
	net.cidr_contains(value, "0.0.0.0/0")
} else = "default IPv6" {
	value := object.get(route, "dest", null)
	is_string(value)
	net.cidr_is_valid(value)
	net.cidr_contains(value, "::/0")
} else = "other" {
	value := object.get(route, "dest", null)
	is_string(value)
	net.cidr_is_valid(value)
} else = "unknown" {
	true
}
