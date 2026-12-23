# Throwaway evidence probe, round 6 part 2, sourced by part 1: never merged.
# Scoped registries, a CA file, allow-git with a direct git package, and
# route E's timing, store reuse and program choice.
W5=(HTTPS_PROXY=http://127.0.0.1:4875/ NO_PROXY=127.0.0.1)
S=http://127.0.0.1:4874/
say "SCOPED REGISTRY (must reach :4874, never registry.npmjs.org)"
run config-flag "${W5[@]}" "${DLX[@]}" "--config.@probe:registry=$S" dlx @probe/cowsay@1.0.0
PREP="echo @probe:registry=$S > \$C/auth.npmrc" run npmrc-auth-file "${W5[@]}" "${DLX[@]}" dlx --npmrc-auth-file=@C@/auth.npmrc @probe/cowsay@1.0.0
PREP="echo @probe:registry=$S > \$C/user.npmrc" run userconfig-env "${W5[@]}" pnpm_config_userconfig=@C@/user.npmrc "${DLX[@]}" dlx @probe/cowsay@1.0.0
run route-E "${W5[@]}" npm_config_cache=@C@ "npm_config_@probe:registry=$S" timeout 120 npx-e @probe/cowsay@1.0.0
run route-E-unreachable "${W5[@]}" npm_config_cache=@C@ "npm_config_@probe:registry=http://127.0.0.1:4876/" timeout 120 npx-e @probe/cowsay@1.0.0
say "CA FILE (server certificate signed by a private CA)"
R6=https://127.0.0.1:4877/
run no-ca pnpm_config_registry=$R6 "${DLX[@]}" dlx cowsay@1.6.0 x
run npm_config_cafile-via-shim pnpm_config_registry=$R6 npm_config_cafile=/tmp/tls/ca.pem npm_config_cache=@C@ timeout 120 npx -y cowsay@1.6.0 x
run pnpm_config_cafile pnpm_config_registry=$R6 pnpm_config_cafile=/tmp/tls/ca.pem "${DLX[@]}" dlx cowsay@1.6.0 x
PREP='printf "registry=https://127.0.0.1:4877/\ncafile=/tmp/tls/ca.pem\n" > $H/.npmrc' run npmrc-cafile-in-HOME "${DLX[@]}" dlx cowsay@1.6.0 x
run route-E-cafile pnpm_config_registry=$R6 npm_config_cafile=/tmp/tls/ca.pem npm_config_cache=@C@ timeout 120 npx-e cowsay@1.6.0 x
run NODE_EXTRA_CA_CERTS pnpm_config_registry=$R6 NODE_EXTRA_CA_CERTS=/tmp/tls/ca.pem "${DLX[@]}" dlx cowsay@1.6.0 x
run SSL_CERT_FILE pnpm_config_registry=$R6 SSL_CERT_FILE=/tmp/tls/ca.pem "${DLX[@]}" dlx cowsay@1.6.0 x
say "ALLOW-GIT=none, git package given directly (must be refused)"
G=github:piuccio/cowsay
run git-direct-default "${DLX[@]}" dlx --package=$G -c 'cowsay git'
run git-direct-npm_config_allow_git=none-via-shim npm_config_allow_git=none npm_config_cache=@C@ timeout 300 npx -y -p $G -c 'cowsay git'
run git-direct-pnpm_config_allow_git=none pnpm_config_allow_git=none "${DLX[@]}" dlx --package=$G -c 'cowsay git'
say "ROUTE E: timing, reuse, program choice"
mkdir -p /c/E /c/D && chown node:node /c/E /c/D
run E-first-cowsay npm_config_cache=/c/E timeout 300 npx-e cowsay@1.6.0 e1
run E-second-cowsay npm_config_cache=/c/E timeout 300 npx-e cowsay@1.6.0 e2
run dlx-first-cowsay npm_config_cache=/c/D timeout 300 npx -y cowsay@1.6.0 d1
run dlx-second-cowsay npm_config_cache=/c/D timeout 300 npx -y cowsay@1.6.0 d2
run E-one-bin-other-name npm_config_cache=/c/E timeout 300 npx-e @modelcontextprotocol/server-everything@2.5.0 --help
run E-p-pkg-cmd npm_config_cache=/c/E timeout 300 npx-e -p cowsay@1.6.0 cowthink e3
echo "route E prototype lines: $(wc -l < /usr/local/bin/npx-e); shim lines: $(wc -l < /usr/local/bin/npx)"
echo "store dirs after E: $(find /c/E -maxdepth 1 | tr '\n' ' ')"
chown -R node:node /c/E
say "PART 2 DONE"
