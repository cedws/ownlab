{
  description = "ownlab: a cloud in a box";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";

  outputs =
    { self, nixpkgs }:
    let
      inherit (nixpkgs) lib;

      # Each system builds for both: itself, and the other one cross-compiled.
      crossNames = {
        x86_64-linux = "gnu64";
        aarch64-linux = "aarch64-multiplatform";
      };
      systems = lib.attrNames crossNames;
      forEachSystem = f: lib.genAttrs systems (system: f nixpkgs.legacyPackages.${system});

      # What the daemon runs (see "Requirements" in the README).
      runtimeTools =
        pkgs: with pkgs; [
          cloud-hypervisor
          erofs-utils
          e2fsprogs
          qemu-utils
          cdrkit
          tailscale
        ];

      ownlabFor =
        buildPkgs: hostSystem:
        let
          native = buildPkgs.stdenv.hostPlatform.system == hostSystem;
          pkgs = if native then buildPkgs else buildPkgs.pkgsCross.${crossNames.${hostSystem}};
        in
        pkgs.callPackage ./nix/package.nix {
          web = self.packages.${buildPkgs.stdenv.hostPlatform.system}.web;
          # Only referred to, so the usual builds do: no need to
          # cross-compile them.
          runtimeTools = runtimeTools nixpkgs.legacyPackages.${hostSystem};
          commit = self.shortRev or self.dirtyShortRev or "none";
          date = self.lastModified;
        };
    in
    {
      packages = forEachSystem (
        pkgs:
        {
          default = ownlabFor pkgs pkgs.stdenv.hostPlatform.system;
          web = pkgs.callPackage ./nix/web.nix { };
        }
        // lib.listToAttrs (
          map (system: lib.nameValuePair "ownlab-${system}" (ownlabFor pkgs system)) systems
        )
      );

      devShells = forEachSystem (pkgs: {
        default = pkgs.mkShell {
          packages =
            with pkgs;
            [
              cargo
              rustc
              clippy
              rustfmt
              cmake
              just
              nodejs_24
            ]
            ++ runtimeTools pkgs;
        };
        # For `just prove`.
        proofs = pkgs.mkShell {
          packages = with pkgs; [
            just
            lean4
          ];
        };
        # For `just verify`.
        verify = pkgs.mkShell {
          packages = [
            pkgs.just
            (pkgs.callPackage ./nix/kani.nix { })
          ];
        };
      });

      formatter = forEachSystem (pkgs: pkgs.nixfmt);
    };
}
