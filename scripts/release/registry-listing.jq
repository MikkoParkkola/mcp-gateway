# Stamp server.json for one release (release.yml, publish-mcp-registry).
# Inputs: --arg version X.Y.Z, --arg image <image:tag>.
# The OCI entry takes the image reference, which already carries the version,
# so its own version field is dropped; npm and cargo entries take the version.
.version = $version
| .packages |= map(
    if .registryType == "oci"
    then del(.version) | .identifier = $image
    else .version = $version
    end)
