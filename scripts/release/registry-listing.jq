# Stamp server.json for one release: the top-level version, the image
# reference (whose tag carries the version, so the OCI entry has none), and
# the version of every other package. Run by release.yml publish-mcp-registry
# and by the fixture tests in test_check_tag_manifest.py RegistryListing.
#   jq --arg version 4.0.0 --arg image ghcr.io/o/r:4.0.0 -f registry-listing.jq server.json
.version = $version
| (.packages[] | select(.registryType == "oci")) |= (del(.version) | .identifier = $image)
| (.packages[] | select(.registryType != "oci") | .version) = $version
