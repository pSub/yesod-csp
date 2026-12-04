{
  description = "yesod-csp";

  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/nixos-26.11";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs =
    {
      self,
      nixpkgs,
      flake-utils,
    }:
    flake-utils.lib.eachDefaultSystem (
      system:
      let
        pkgs = import nixpkgs { inherit system; };
        # A committed cabal2nix expression, not callCabal2nix: that builds during evaluation, so
        # flakes using yesod-csp couldn't be evaluated for another platform. Regenerate it with
        # `cabal2nix . > yesod-csp.nix` when the dependencies in yesod-csp.cabal change.
        yesod-csp = pkgs.haskellPackages.callPackage ./yesod-csp.nix { };
      in
      {
        packages.yesod-csp = yesod-csp;
        packages.default = yesod-csp;
        devShells.default = yesod-csp.env.overrideAttrs (old: {
          nativeBuildInputs = old.nativeBuildInputs ++ [ pkgs.cabal-install ];
        });
      }
    );
}
