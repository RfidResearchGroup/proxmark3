with import <nixpkgs> { };

mkShell {
  nativeBuildInputs = [
    git
    pkg-config
    gcc-arm-embedded
    udevCheckHook
    readline
    bzip2
    openssl
    jansson
    gd
    lz4
    zlib
    whereami
    lua5_4
    bluez5
    python3
    qt6Packages.qtbase
    qt6Packages.wrapQtAppsHook
  ];
}
