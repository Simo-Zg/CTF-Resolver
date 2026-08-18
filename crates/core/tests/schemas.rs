use serde_json::Value;
use std::fs;
use std::path::PathBuf;

#[test]
fn all_published_schemas_are_well_formed_and_versioned() {
    let workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    let schema_directory = workspace.join("schemas");
    let expected = [
        "config.schema.json",
        "event.schema.json",
        "evidence.schema.json",
        "plugin-message.schema.json",
        "report.schema.json",
        "run-manifest.schema.json",
        "sandbox-status.schema.json",
        "source-provenance.schema.json",
        "tool-manifest.schema.json",
        "vulnerability-record.schema.json",
        "worker-request.schema.json",
        "worker-response.schema.json",
    ];
    for name in expected {
        let path = schema_directory.join(name);
        let schema: Value = serde_json::from_slice(&fs::read(&path).unwrap())
            .unwrap_or_else(|error| panic!("{} is malformed: {error}", path.display()));
        assert_eq!(
            schema["$schema"],
            "https://json-schema.org/draft/2020-12/schema",
            "{} uses the wrong JSON Schema dialect",
            path.display()
        );
        assert!(
            schema["$id"]
                .as_str()
                .is_some_and(|identifier| identifier.ends_with(name)),
            "{} has no stable schema identifier",
            path.display()
        );
    }
}

#[test]
fn shipped_tool_manifest_passes_runtime_policy_validation() {
    let workspace = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf();
    ctf_resolver_core::tools::ToolManifest::load(workspace.join("tools.yaml")).unwrap();
}
