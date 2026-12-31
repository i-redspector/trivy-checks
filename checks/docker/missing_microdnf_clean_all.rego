# METADATA
# title: "'microdnf clean all' missing"
# description: "Cached package data should be cleaned after installation to reduce image size."
# scope: package
# schemas:
# - input: schema["dockerfile"]
# related_resources:
# - https://docs.docker.com/develop/develop-images/dockerfile_best-practices/
# custom:
#   id: DS-0027
#   long_id: docker-purge-microdnf-package-cache
#   aliases:
#     - AVD-DS-0027
#     - DS027
#     - purge-microdnf-package-cache
#     - docker-purge-microdnf-package-cache
#   severity: HIGH
#   recommended_action: "Add 'microdnf clean all' to Dockerfile"
#   input:
#     selector:
#     - type: dockerfile
#   examples: checks/docker/missing_microdnf_clean_all.yaml
package builtin.dockerfile.DS027

import rego.v1

import data.lib.cmdutil
import data.lib.docker

deny contains res if {
	some run in docker.run
	arg := cmdutil.to_command_string(run.Value)
	commands := [args | some tokens in sh.parse_commands(arg); args := microdnf_args(tokens)]
	some i, args in commands
	is_install(args)
	not cleaned_after(commands, i)
	msg := sprintf("'microdnf clean all' is missed: %s", [arg])
	res := result.new(msg, run)
}

# microdnf_args returns the arguments after microdnf, also when it is run with sudo
# or by its path (/usr/bin/microdnf)
microdnf_args(tokens) := array.slice(tokens, 1, count(tokens)) if {
	is_microdnf(tokens[0])
}

microdnf_args(tokens) := array.slice(tokens, 2, count(tokens)) if {
	tokens[0] == "sudo"
	is_microdnf(tokens[1])
}

is_microdnf(token) if token == "microdnf"

is_microdnf(token) if endswith(token, "/microdnf")

install_commands := {"install", "reinstall"}

is_install(args) if positional(args)[0] in install_commands

is_clean_all(args) if {
	pos := positional(args)
	pos[0] == "clean"
	"all" in array.slice(pos, 1, count(pos))
}

cleaned_after(commands, i) if {
	some j, args in commands
	j > i
	is_clean_all(args)
}

# options that take their value as the next argument, as in --enablerepo ubi-9-appstream
options_with_value := {
	"--config",
	"--installroot",
	"--releasever",
	"--enablerepo",
	"--disablerepo",
	"--repo",
	"--setopt",
	"--setgroup",
	"--platform-id",
}

is_option_value(args, i) if {
	i > 0
	args[i - 1] in options_with_value
}

positional(args) := [arg |
	some i, arg in args
	not startswith(arg, "-")
	not is_option_value(args, i)
]
