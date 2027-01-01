# Kani, which checks the proofs in the Rust code (`just verify`): its release
# with the Rust toolchain it was built against, as neither is in nixpkgs.
{
  lib,
  stdenv,
  fetchurl,
  autoPatchelfHook,
  makeWrapper,
  zlib,
}:
let
  version = "0.69.0";
  date = "2026-12-22"; # of the toolchain: `rust-toolchain-version` in the release
  target = stdenv.hostPlatform.rust.rustcTarget;
  hashes = {
    aarch64-unknown-linux-gnu = {
      kani = "dbf9545e7a4d9c0daeb0e66ac095c3d9dd42aeb89acb976ccf942d41ea6925ec";
      rustc = "ba2b26ff198896854a4a1fee01d571d5781d7279dc63bf0a6f6001c855ded271";
      cargo = "8557aa4f51b73e43baee103d24ea0cf1b0251b83d38aea07830504c738b5112c";
      rust-std = "80f6aa7182b83907b756f22f34c86f18b2e78b3f4627e687d7931f775552124b";
    };
    x86_64-unknown-linux-gnu = {
      kani = "1e1085ea784c153027bc0160b37fc530efbebad31751158f2a8063684de23e35";
      rustc = "32e389d2aac5097ff6ad6398ce6fc23ae1c6a53957d3cb698ef725df90ace7f8";
      cargo = "8d54931fa7cc8aa8c0fcacd313609c711d466db72e1303c8184ed5cd2216dfdd";
      rust-std = "03459881a179d9ac30e5dd51b808ccc4836ffe17326441fed95918eb0f141e4e";
    };
  };
  component =
    name:
    fetchurl {
      url = "https://static.rust-lang.org/dist/${date}/${name}-beta-${target}.tar.xz";
      sha256 = hashes.${target}.${name};
    };
in
stdenv.mkDerivation {
  pname = "kani";
  inherit version;

  src = fetchurl {
    url = "https://github.com/model-checking/kani/releases/download/kani-${version}/kani-${version}-${target}.tar.gz";
    sha256 = hashes.${target}.kani;
  };
  toolchain = map component [
    "rustc"
    "cargo"
    "rust-std"
  ];

  nativeBuildInputs = [
    autoPatchelfHook
    makeWrapper
  ];
  buildInputs = [
    (lib.getLib stdenv.cc.cc)
    zlib
  ];
  dontStrip = true;

  installPhase = ''
    runHook preInstall
    mkdir -p $out/lib/kani $out/bin
    cp -r . $out/lib/kani
    rm -rf $out/lib/kani/toolchain
    for t in $toolchain; do
      mkdir part
      tar xf $t -C part --strip-components=1
      bash part/install.sh --prefix=$out/lib/kani/toolchain --disable-ldconfig
      rm -r part
    done
    addAutoPatchelfSearchPath $out/lib/kani/toolchain/lib
    # It tells by its name whether it is to work on a whole crate.
    makeWrapper $out/lib/kani/bin/kani-driver $out/bin/cargo-kani \
      --argv0 cargo-kani \
      --prefix PATH : $out/lib/kani/bin:$out/lib/kani/toolchain/bin
    ln -s $out/lib/kani/toolchain/bin/cargo $out/bin/cargo
    runHook postInstall
  '';

  meta = {
    description = "Model checker for Rust";
    homepage = "https://github.com/model-checking/kani";
    license = with lib.licenses; [
      mit
      asl20
    ];
    platforms = [
      "aarch64-linux"
      "x86_64-linux"
    ];
    sourceProvenance = [ lib.sourceTypes.binaryNativeCode ];
  };
}
