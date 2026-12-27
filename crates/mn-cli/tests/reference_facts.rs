use mn_cli::ref_catalog::render_reference_facts_yaml;
use std::env;
use std::fs;
use std::path::PathBuf;

#[test]
fn reference_facts_manifest_matches_catalog() -> Result<(), String> {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let facts_path = manifest_dir.join("../../.srx/reference-facts.yaml");
    let expected = render_reference_facts_yaml();
    if env::var_os("SRX_UPDATE_FACTS").is_some_and(|v| v == "1") {
        fs::write(&facts_path, &expected)
            .map_err(|e| format!("Failed writing {}: {e}", facts_path.display()))?;
    }
    let actual = fs::read_to_string(&facts_path)
        .map_err(|e| format!("Failed reading {}: {e}", facts_path.display()))?;
    assert_eq!(
        actual, expected,
        ".srx/reference-facts.yaml drifted; run SRX_UPDATE_FACTS=1 cargo test -p mn-cli --test reference_facts"
    );
    Ok(())
}
