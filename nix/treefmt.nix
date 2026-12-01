{ pkgs, ... }:
{
  runtimeInputs = [
    pkgs.ast-grep
    # Rust port: unlike the GHC-based nixfmt it also evaluates on
    # platforms without a Haskell toolchain (riscv64).
    pkgs.nixfmt-rs
    pkgs.rustfmt
  ];
  settings = {
    # upstream C, not ours to reformat; it stays under astyle
    excludes = [ "src/**" ];
    formatter = {
      ast-grep = {
        command = "ast-grep";
        options = [ "scan" ];
        includes = [ "*.rs" ];
      };
      nixfmt = {
        command = "nixfmt";
        includes = [ "*.nix" ];
      };
      rustfmt = {
        command = "rustfmt";
        options = [
          "--config"
          "skip_children=true"
          "--edition"
          "2024"
        ];
        includes = [ "*.rs" ];
      };
    };
  };
}
