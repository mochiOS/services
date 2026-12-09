//! Private request shared by the socket dispatcher and its provider.
use mochios_filesystem_protocol::namespace_policy::{self, NamespacePolicy};
use mochios_posix_protocol::socket::{Address, MAX_ADDRESS_LEN};

pub const MAGIC: &[u8; 4] = b"SOCO";
const POLICY_START: usize = MAGIC.len() + size_of::<u64>();
const ADDRESS_START: usize = POLICY_START + namespace_policy::LEN;
pub const MAX_LEN: usize = ADDRESS_START + MAX_ADDRESS_LEN;

pub fn encode<'a>(
    buffer: &'a mut [u8; MAX_LEN],
    process_id: u64,
    policy: NamespacePolicy,
    address: Address<'_>,
) -> Result<&'a [u8], i32> {
    buffer[..MAGIC.len()].copy_from_slice(MAGIC);
    buffer[MAGIC.len()..POLICY_START].copy_from_slice(&process_id.to_le_bytes());
    buffer[POLICY_START..ADDRESS_START].copy_from_slice(&policy.encode());
    let n = address
        .encode(&mut buffer[ADDRESS_START..])
        .map_err(|_| -22)?;
    Ok(&buffer[..ADDRESS_START + n])
}

pub fn decode(bytes: &[u8]) -> Result<(u64, NamespacePolicy, Address<'_>), i32> {
    if bytes.len() < ADDRESS_START || !bytes.starts_with(MAGIC) {
        return Err(-22);
    }
    let pid = u64::from_le_bytes(
        bytes[MAGIC.len()..POLICY_START]
            .try_into()
            .map_err(|_| -22)?,
    );
    let policy = NamespacePolicy::decode(&bytes[POLICY_START..ADDRESS_START]).map_err(|_| -22)?;
    let address = Address::decode(&bytes[ADDRESS_START..]).map_err(|_| -22)?;
    Ok((pid, policy, address))
}
