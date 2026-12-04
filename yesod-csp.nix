{ mkDerivation, attoparsec, base, base64-bytestring, bytestring
, case-insensitive, entropy, hspec, lib, mime, network-uri, syb
, template-haskell, text, wai, wai-extra, yesod, yesod-core
, yesod-test
}:
mkDerivation {
  pname = "yesod-csp";
  version = "0.3.0.0";
  src = ./.;
  libraryHaskellDepends = [
    attoparsec base base64-bytestring case-insensitive entropy mime
    network-uri syb template-haskell text wai yesod yesod-core
  ];
  testHaskellDepends = [
    attoparsec base bytestring hspec mime text wai-extra yesod
    yesod-test
  ];
  description = "Add CSP headers to Yesod apps";
  license = lib.licenses.mit;
}
