//! Narrow the verified capability set for a single administrator operation.
//! The caller binds the authenticated image, argv and resulting set to consent.
use mochios_signature_protocol::InstallProvenance;

pub(crate) fn allowed<'a>(
    provenance: InstallProvenance,
    package: &str,
    binding: Option<&str>,
    path: &str,
    mut argv: impl Iterator<Item = &'a str>,
) -> bool {
    const TOOL: &str = "/system/bin/pkg";
    provenance == InstallProvenance::BuiltIn
        && package == "org.mochios.coreutils"
        && binding == Some(TOOL)
        && path == TOOL
        && matches!(argv.next(), Some("pkg" | TOOL))
        && argv.next() == Some("list")
        && matches!(argv.next(), None | Some("--json"))
        && argv.next().is_none()
}

pub(crate) fn required(name: &str) -> bool {
    matches!(name, "package.inspect" | "ipc.client" | "fs.read.all")
}

#[cfg(test)]
mod tests {
    use super::*;
    use InstallProvenance::{BuiltIn, Development, VerifiedPackage};

    const ID: &str = "org.mochios.coreutils";
    const PATH: &str = "/system/bin/pkg";

    #[test]
    fn requires_authenticated_builtin_and_exact_path() {
        let args = ["pkg", "list"].into_iter();
        for provenance in [Development, VerifiedPackage] {
            assert!(!allowed(provenance, ID, Some(PATH), PATH, args.clone()));
        }
        assert!(!allowed(BuiltIn, "other", Some(PATH), PATH, args.clone()));
        assert!(!allowed(BuiltIn, ID, None, PATH, args.clone()));
        assert!(!allowed(
            BuiltIn,
            ID,
            Some("/system/bin/mpk"),
            PATH,
            args.clone()
        ));
        assert!(!allowed(BuiltIn, ID, Some(PATH), "/tmp/pkg", args));
    }

    #[test]
    fn only_exact_listing_forms() {
        let permits = |args: &[&str]| allowed(BuiltIn, ID, Some(PATH), PATH, args.iter().copied());
        assert!(permits(&["pkg", "list"]));
        assert!(permits(&[PATH, "list", "--json"]));
        for args in [
            &[][..],
            &["pkg"],
            &["other", "list"],
            &["pkg", "install"],
            &["pkg", "update"],
            &["pkg", "remove"],
            &["pkg", "search"],
            &["pkg", "list", "--json", "extra"],
            &["pkg", "list", "--other"],
        ] {
            assert!(!permits(args));
        }
    }

    #[test]
    fn no_mutations_network_or_child_processes() {
        for name in [
            "fs.write.tmp",
            "fs.write.all",
            "process.spawn",
            "net.connect",
            "net.http.request",
            "net.tls.connect",
            "package.install",
            "package.remove",
            "package.update",
        ] {
            assert!(!required(name));
        }
        assert!(required("package.inspect"));
    }
}
