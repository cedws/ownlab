{
  lib,
  rustPlatform,
  cacert,
  cmake,
  makeBinaryWrapper,
  web,
  runtimeTools,
  commit,
  date,
}:

let
  manifest = lib.importTOML ../Cargo.toml;
in
rustPlatform.buildRustPackage {
  pname = "ownlab";
  inherit (manifest.workspace.package) version;

  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../crates
      ../examples
      ../openapi.json
    ];
  };
  cargoLock.lockFile = ../Cargo.lock;

  nativeBuildInputs = [
    cmake # aws-lc-sys
    makeBinaryWrapper
  ];
  dontUseCmakeConfigure = true;
  # HTTP clients don't start without root certificates.
  nativeCheckInputs = [ cacert ];

  env.GIT_COMMIT = commit;

  preBuild = ''
    export SOURCE_DATE_EPOCH=${toString date}
    # nixpkgs asks for its own AWS-LC; use the one the crate bundles, as
    # releases do.
    export AWS_LC_SYS_USE_SYSTEM=0
    mkdir -p web
    cp -r ${web} web/dist
  '';

  cargoBuildFlags = [
    "--package"
    "ownlab"
  ];
  cargoTestFlags = [ "--workspace" ];

  # Tools already in PATH go first.
  postInstall = ''
    wrapProgram $out/bin/ownlab --suffix PATH : ${lib.makeBinPath runtimeTools}
  '';

  meta = {
    description = "A cloud in a box";
    homepage = "https://github.com/cedws/ownlab";
    license = with lib.licenses; [
      mit
      asl20
    ];
    mainProgram = "ownlab";
    platforms = [
      "x86_64-linux"
      "aarch64-linux"
    ];
  };
}
