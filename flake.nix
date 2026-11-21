{
  description = "SOPS built from this repository";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      lib = nixpkgs.lib;
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = lib.genAttrs systems;

      version =
        let
          matches = builtins.match ''.*var Version = "([^"]+)".*'' (builtins.readFile ./version/version.go);
        in
        if matches != null then
          builtins.head matches
        else
          throw "Failed to extract Version from version/version.go";

      src =
        let
          fs = lib.fileset;
        in
        fs.toSource {
          root = ./.;
          fileset = fs.difference (fs.fromSource (lib.cleanSource ./.)) (
            fs.unions [
              (fs.maybeMissing ./.github)
              (fs.maybeMissing ./.gitignore)
              (fs.maybeMissing ./.git-blame-ignore-revs)
              (fs.maybeMissing ./.goreleaser.yaml)
              (fs.maybeMissing ./.release)
              (fs.maybeMissing ./CHANGELOG.md)
              (fs.maybeMissing ./CHANGELOG.rst)
              (fs.maybeMissing ./CODE_OF_CONDUCT.md)
              (fs.maybeMissing ./CONTRIBUTING.md)
              (fs.maybeMissing ./DCO)
              (fs.maybeMissing ./Makefile)
              (fs.maybeMissing ./README.rst)
              (fs.maybeMissing ./bin)
              (fs.maybeMissing ./dist)
              (fs.maybeMissing ./docs)
              (fs.maybeMissing ./flake.lock)
              (fs.maybeMissing ./flake.nix)
              (fs.maybeMissing ./functional-tests/Cargo.lock)
              (fs.maybeMissing ./functional-tests/Cargo.toml)
              (fs.maybeMissing ./functional-tests/bin)
              (fs.maybeMissing ./functional-tests/sops)
              (fs.maybeMissing ./functional-tests/src)
              (fs.maybeMissing ./functional-tests/target)
              (fs.maybeMissing ./profile.out)
              (fs.maybeMissing ./rust-toolchain.toml)
              (fs.maybeMissing ./vendor)
              (fs.fileFilter (file: file.hasExt "patch") ./.)
            ]
          );
        };

      mkSops =
        pkgs:
        pkgs.buildGoModule (finalAttrs: {
          pname = "sops";
          inherit version src;
          vendorHash = "sha256-Nw446l0ZYuaMywG0k9sff/SpQdZLgJ+PX83nINI1uaw=";

          __structuredAttrs = true;

          subPackages = [ "cmd/sops" ];
          env.CGO_ENABLED = 0;
          ldflags = [
            "-s"
            "-w"
            "-X github.com/getsops/sops/v3/version.Version=${finalAttrs.version}"
          ];

          nativeBuildInputs = [ pkgs.installShellFiles ];

          checkPhase = ''
            runHook preCheck
            export GOFLAGS=''${GOFLAGS//-trimpath/}
            unset SOPS_AGE_KEY SOPS_AGE_KEY_FILE SOPS_AGE_KEY_CMD SOPS_AGE_RECIPIENT SOPS_AGE_SSH_PRIVATE_KEY_FILE SOPS_AGE_SSH_PRIVATE_KEY_CMD
            mapfile -t testPkgs < <(go list ./... | grep -vE '/(hcvault|kms|pgp)$')
            LANG=en_US.UTF-8 go test -vet=off -p "$NIX_BUILD_CORES" "''${testPkgs[@]}"
            runHook postCheck
          '';

          postInstall =
            lib.optionalString (pkgs.stdenv.buildPlatform.canExecute pkgs.stdenv.hostPlatform)
              ''
                installShellCompletion --cmd sops \
                  --bash <("$out/bin/sops" completion bash) \
                  --zsh <("$out/bin/sops" completion zsh)
              '';

          nativeInstallCheckInputs = [ pkgs.age ];
          doInstallCheck = true;
          installCheckPhase = ''
            runHook preInstallCheck

            versionOutput="$("$out/bin/sops" --disable-version-check --version)"
            if [[ "$versionOutput" != "sops ${finalAttrs.version}" ]]; then
              echo "Unexpected version output: $versionOutput" >&2
              exit 1
            fi

            checkDir="$(mktemp -d)"
            ageKeyFile="$checkDir/age-key.txt"
            ageRecipient="$(age-keygen -o "$ageKeyFile" 2>&1 | sed -n 's/^Public key: //p')"
            export SOPS_AGE_KEY_FILE="$ageKeyFile"

            cat >"$checkDir/plain.env" <<'EOF'
            # plain comment
            # ** secret comment **
            SECRET=super-secret-value
            PUBLIC_unencrypted=public-value
            EOF

            "$out/bin/sops" encrypt --age "$ageRecipient" --output-type dotenv_without_comment --output "$checkDir/enc.env" "$checkDir/plain.env"
            if grep -qE "super-secret-value|secret comment" "$checkDir/enc.env"; then
              echo "Plaintext secret leaked into encrypted dotenv output" >&2
              exit 1
            fi
            grep -q "^# plain comment$" "$checkDir/enc.env"
            grep -qE "^# \*\*ENC\[AES256_GCM,.*,type:comment\]\*\*$" "$checkDir/enc.env"
            grep -q "^PUBLIC_unencrypted=public-value$" "$checkDir/enc.env"

            "$out/bin/sops" decrypt --output "$checkDir/dec.env" "$checkDir/enc.env"
            cmp -s "$checkDir/plain.env" "$checkDir/dec.env"

            runHook postInstallCheck
          '';

          passthru.withAgePlugins =
            filter:
            pkgs.runCommand "sops-${finalAttrs.version}-with-age-plugins"
              {
                nativeBuildInputs = [ pkgs.makeWrapper ];
                meta.mainProgram = "sops";
              }
              ''
                makeWrapper ${lib.getBin finalAttrs.finalPackage}/bin/sops $out/bin/sops \
                  --prefix PATH : "${lib.makeBinPath (filter pkgs.age.passthru.plugins)}"
              '';

          meta = {
            description = "Simple and flexible tool for managing secrets";
            homepage = "https://getsops.io/";
            changelog = "https://github.com/getsops/sops/blob/v${finalAttrs.version}/CHANGELOG.md";
            license = lib.licenses.mpl20;
            mainProgram = "sops";
            platforms = lib.platforms.linux;
          };
        });
    in
    {
      packages = forAllSystems (
        system:
        let
          pkgs = nixpkgs.legacyPackages.${system};
        in
        {
          sops = mkSops pkgs;
          default = self.packages.${system}.sops;
        }
      );

      checks = forAllSystems (system: {
        inherit (self.packages.${system}) sops;
      });

      overlays.default = final: _prev: {
        sops = self.packages.${final.stdenv.hostPlatform.system}.sops or (mkSops final);
      };
    };
}
