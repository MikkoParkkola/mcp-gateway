# True when a registry ServerResponse (GET /v0.1/servers/{name}/versions/{version},
# docs/reference/api/openapi.yaml in modelcontextprotocol/registry) lists
# exactly this release: its version, and the oci, npm and cargo packages, no
# more and no fewer. Used with `jq -e`, so anything else exits non-zero.
#   jq -e --arg version 4.0.0 -f registry-readback.jq response.json
.server.version == $version
and ([.server.packages[]?.registryType] | sort) == ["cargo", "npm", "oci"]
