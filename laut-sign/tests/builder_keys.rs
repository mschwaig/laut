//! The VM signers load private keys, while the trace corpus only exercises the public keys.

use laut_sign::keyfiles::{parse_private_key_file, parse_public_key};
use ml_dsa::Keypair;
use std::{fs, path::Path};

#[test]
fn vm_builder_keys_match_the_fixture_public_keys() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../testkeys");
    for builder in ["builderA", "builderB"] {
        let base = dir.join(format!("{builder}_key"));
        let key = parse_private_key_file(&base.with_extension("private")).unwrap();
        let pem = fs::read_to_string(base.with_extension("public")).unwrap();
        assert_eq!(
            key.verifying_key(),
            parse_public_key(&pem).unwrap(),
            "{builder}"
        );
    }
}
