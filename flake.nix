
{
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs { inherit system; };
    in {
      devShells.${system}.default = pkgs.mkShell {
        nativeBuildInputs = with pkgs; [
          cargo
          rustc
          (rustfmt.override { asNightly = true; })
          clippy
          rust-analyzer

          pkg-config

          (python3.withPackages (ps: with ps; [
            pefile
            protobuf
          ]))
        ];

        buildInputs = with pkgs; [
          wayland
        ];
      };
    };
}
