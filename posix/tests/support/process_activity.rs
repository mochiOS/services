//! Include the native activity counter in isolated ProcessObject tests.
pub fn module() -> String {
    let source = include_str!("../../../../core/src/task/authority_transition.rs");
    let start = source.find("const FROZEN").unwrap();
    let end = source.find("pub(crate) struct Mutation").unwrap();
    format!(
        "mod authority_transition {{\nuse core::sync::atomic::{{AtomicU64, Ordering}};\n{}\n}}\n",
        &source[start..end]
    )
}
