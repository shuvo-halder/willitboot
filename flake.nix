{
  description = "willitboot - pre-reboot safety checker: will your server come back after reboot?";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = nixpkgs.legacyPackages.${system};
      in
      {
        packages = {
          willitboot = pkgs.callPackage ./packaging/nix/default.nix { };
          default = self.packages.${system}.willitboot;
        };

        apps = {
          willitboot = flake-utils.lib.mkApp {
            drv = self.packages.${system}.willitboot;
          };
          default = self.apps.${system}.willitboot;
        };

        devShells.default = pkgs.mkShell {
          packages = [ pkgs.python3 ];
        };
      });
}
