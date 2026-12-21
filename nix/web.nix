# The web console's frontend, which the daemon embeds.
{
  lib,
  buildNpmPackage,
  importNpmLock,
  nodejs_24,
}:

buildNpmPackage {
  pname = "ownlab-web";
  version = "0.0.0";

  src = lib.fileset.toSource {
    root = ../web;
    fileset = lib.fileset.gitTracked ../web;
  };

  nodejs = nodejs_24;
  npmDeps = importNpmLock { npmRoot = ../web; };
  npmConfigHook = importNpmLock.npmConfigHook;

  installPhase = ''
    runHook preInstall
    cp -r dist $out
    runHook postInstall
  '';
}
