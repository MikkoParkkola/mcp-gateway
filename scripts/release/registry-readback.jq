# Exit-status check on the registry's answer for one release:
#   jq -e --arg version X.Y.Z --arg digest sha256:... -f registry-readback.jq answer.json
# The answer looks like {server: {name, version, packages: [...]}}. Passing
# means this server at this version, with exactly three packages: a crate and
# an npm package at the version, and the image named `<tag>@<digest>`.
def want($type; $id; $v): {registryType: $type, identifier: $id, version: $v};
def shape: if .registryType == "oci"
           then {registryType, identifier}
           else {registryType, identifier, version} end;

.server as $s
| ($s.name == "io.github.MikkoParkkola/mcp-gateway")
  and ($s.version == $version)
  and (([$s.packages[]? | shape] | sort_by(.registryType)) ==
       [ want("cargo"; "mcp-gateway"; $version),
         want("npm"; "@mikkoparkkola/mcp-gateway"; $version),
         {registryType: "oci",
          identifier: "ghcr.io/mikkoparkkola/mcp-gateway:\($version)@\($digest)"} ])
