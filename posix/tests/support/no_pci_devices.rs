//! These host fixtures have no physical devices, so no device grants are added.
pub(crate) fn grants(
    capabilities: &[String],
    _identity: &crate::resolver::ApplicationIdentity,
) -> Result<Vec<String>, mochi_user_syscall::SysError> {
    Ok(capabilities.to_vec())
}
