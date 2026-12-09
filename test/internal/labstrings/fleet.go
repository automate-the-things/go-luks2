// Copyright (c) 2026 Jeremy Hahn
//
// SPDX-License-Identifier: Apache-2.0

package labstrings

import "regexp"

// The shapes the fleet pattern set matches. Each is generic and names no fleet
// value; its first submatch is the key that Digest hashes and a pattern's
// Digests are checked against.
var (
	// shapeIPv4 is any dotted-quad address. The key is its /24 prefix, the
	// first three octets, so one digest covers a whole subnet.
	shapeIPv4 = regexp.MustCompile(`\b(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}\b`)

	// shapePort is a port after a colon, as in a URL or an ssh remote. The key
	// is the number.
	shapePort = regexp.MustCompile(`:(\d+)\b`)

	// shapeNumberedHost is a <word>-<2 digits> host name. The key is the word.
	shapeNumberedHost = regexp.MustCompile(`(?i)\b([a-z]+)-\d{2}\b`)

	// shapeLetteredHost is a <word>-<letter> host name. The word folds case
	// and the letter does not: such hosts are written in lower case, and
	// "Alt-F" is a key chord. The key is the word.
	shapeLetteredHost = regexp.MustCompile(`(?i:\b([a-z]+))-[a-z]\b`)

	// shapeWord is a bare word, optionally under .internal: a host or login
	// name on its own. The key is the word, so a longer word that merely
	// contains a value is a different key.
	shapeWord = regexp.MustCompile(`\b(\w+)(?i:\.internal)?\b`)

	// shapeHomeDir is a /home/<name> path component. The key is the name.
	shapeHomeDir = regexp.MustCompile(`/home/(\w+)`)

	// shapeMount is a /mnt/<name> path component. The key is the name's
	// leading letters.
	shapeMount = regexp.MustCompile(`/mnt/([[:alpha:]]+)`)
)

// The fleet pattern set: shapes and the digests of the fleet values each may match; RFC 1918 space at large is not banned.
func init() {
	fleet = []Pattern{
		{
			Class:    ClassLabAddress,
			Expr:     shapeIPv4,
			Digests:  []string{"0fd11a7e15b718089a817a496f55dc61028804468e7fca35315fc3a74b4c2ee7"},
			Guidance: "use an RFC 5737 documentation address (198.51.100.0/24) or a name under .example.com",
		},
		{
			// The forge's web and API port, which follows its address or
			// its name in every URL that leaks it.
			Class:    ClassLabAddress,
			Expr:     shapePort,
			Digests:  []string{"45d0b0cfae9c7ad30de41cbfe2363dc68a55004614119d603bdbc2d816a847dc"},
			Guidance: "a forge URL belongs in a CI repository variable; an example uses https://forge.example",
		},
		{
			// The forge's ssh port.
			Class:    ClassLabAddress,
			Expr:     shapePort,
			Digests:  []string{"514e86d677898cf061033c8b0f6cc692ec407de08d4a970a10befce5d92a698e"},
			Guidance: "a forge remote belongs in a CI repository variable; an example uses ssh://git@forge.example/",
		},
		{
			Class:    ClassLabHost,
			Expr:     shapeNumberedHost,
			Digests:  []string{"b6e34e4b0c3d71cecb55067fb233c567d066a34ac65a23381975228453f23494"},
			Guidance: "name the role, not the machine: ci-runner-01, gpu-host.internal, luks.example.com",
		},
		{
			Class:    ClassLabHost,
			Expr:     shapeNumberedHost,
			Digests:  []string{"b5c92b6e883adc4e75789016b823a64d03992fe8f0048ef63aa54202149540a5"},
			Guidance: "a CI runner's own hostname is never load-bearing: ci-runner-01 reads the same",
		},
		{
			Class:    ClassLabHost,
			Expr:     shapeWord,
			Digests:  []string{"9e5f8d57e0d598fa6d45a1084ed5b9eec0914d2b9ef7223667d387c3272656da"},
			Guidance: "name the role, not the machine: gpu-host.internal, npu-host.internal",
		},
		{
			Class:    ClassLabHost,
			Expr:     shapeWord,
			Digests:  []string{"c380ecb916c2e19d9c5def296403ff8e356e60d6bf30c89a8ff845cc48137169"},
			Guidance: "name the role, not the machine: build-host.internal, batch-runner",
		},
		{
			Class:    ClassLabHost,
			Expr:     shapeNumberedHost,
			Digests:  []string{"b48e724eb2fce521f5f7036f50a7fe46a47a6efe101523eb2f036697b7178f3d"},
			Guidance: "name the role, not the machine: tunnel-gateway.internal, gateway.example",
		},
		{
			Class:    ClassLabHost,
			Expr:     shapeNumberedHost,
			Digests:  []string{"8978ab0b82d5f91ed0c196e64d2c00ec9e93ba7949a4689310f85656d9d2fa39"},
			Guidance: "name the role, not the machine: agent-01, ci-runner-01",
		},
		{
			// The control hosts.
			Class:    ClassLabHost,
			Expr:     shapeLetteredHost,
			Digests:  []string{"0c1c5de3bbc7718d626b027140f426d4f3c012c9b4337d5be7608312b3f11725"},
			Guidance: "name the role, not the machine: coordinator.internal, forge.example",
		},
		{
			Class:    ClassOwnerPath,
			Expr:     shapeHomeDir,
			Digests:  []string{"bf67da6f9c566afc535570a08198d3ae859368c134c6619a922c56af136801f8"},
			Guidance: "make the path relative to the repository root, or use /var/lib, /srv, or a home directory named for a role",
		},
		{
			// The lab's NFS mount, named for a workstation.
			Class:    ClassOwnerPath,
			Expr:     shapeMount,
			Digests:  []string{"b6e34e4b0c3d71cecb55067fb233c567d066a34ac65a23381975228453f23494"},
			Guidance: "the lab's NFS mount does not exist anywhere else; use a repository-relative path",
		},
		{
			// The forge owner in a module path is a different, public name;
			// the key is a whole word, so a longer word is a different key.
			Class:    ClassOwnerAccount,
			Expr:     shapeWord,
			Digests:  []string{"bf67da6f9c566afc535570a08198d3ae859368c134c6619a922c56af136801f8"},
			Guidance: "name the role, not the person: agent, ci, user@example.com",
			YieldsTo: ClassOwnerPath,
		},
	}
}
