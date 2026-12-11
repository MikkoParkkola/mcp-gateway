# True when a registry ServerResponse (GET /v0.1/servers/{name}/versions/{version},
# docs/reference/api/openapi.yaml in modelcontextprotocol/registry) lists
# exactly this release: the server name and version, and exactly three
# packages, each with this release's identifier and version (the image
# reference carries its version in the tag). Used with `jq -e`, so anything
# else exits non-zero.
#   jq -e --arg version 4.0.0 -f registry-readback.jq response.json
.server.name == "io.github.MikkoParkkola/mcp-gateway"
and .server.version == $version
and ([.server.packages[]?
      | if .registryType == "oci" then {registryType, identifier}
        else {registryType, identifier, version} end]
     | sort_by(.registryType))
  == [
    {registryType: "cargo", identifier: "mcp-gateway", version: $version},
    {registryType: "npm", identifier: "@mikkoparkkola/mcp-gateway", version: $version},
    {registryType: "oci", identifier: ("ghcr.io/mikkoparkkola/mcp-gateway:" + $version)}
  ]
