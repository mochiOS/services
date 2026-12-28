use alloc::format;
use alloc::string::ToString;

use mochi_user_platform as platform;

use crate::package_index::{PackageIndex, package_manifest_by_id, service_binary_path};
use crate::resolver::{authorize_spawn_image, verified_manifest};

const SERVICE_MANAGER_PACKAGE_ID: &str = "org.mochios.service-manager";
const SIGNATURE_PACKAGE_ID: &str = "org.mochios.signature";
const PACKAGE_PACKAGE_ID: &str = "org.mochios.package";

fn stderr_line(message: &str) {
    let _ = platform::io::stderr(message.as_bytes());
    let _ = platform::io::stderr(b"\n");
}

fn spawn_service_by_package(
    index: &PackageIndex,
    package_id: &str,
    trusted_images: &crate::trusted_images::TrustedImages,
) -> Result<u64, mochi_user_syscall::SysError> {
    if index.duplicate {
        return Err(mochi_user_syscall::SysError::from_raw(
            mochi_user_syscall::EINVAL as i64,
        ));
    }
    let (_, manifest_path) = package_manifest_by_id(index, package_id).map_err(|error| {
        stderr_line(&format!(
            "capability.service: package lookup failed id={} errno={}",
            package_id,
            error.errno().unwrap_or(0)
        ));
        error
    })?;
    let verified = verified_manifest(&manifest_path, crate::bootstrap_file::read_file)?;
    if verified.identity.package_id != package_id {
        return Err(mochi_user_syscall::SysError::from_raw(
            mochi_user_syscall::EACCES as i64,
        ));
    }
    let service_path = service_binary_path(&verified.manifest).ok_or_else(|| {
        stderr_line(&format!(
            "capability.service: service binary missing id={}",
            package_id
        ));
        mochi_user_syscall::SysError::from_raw(mochi_user_syscall::EINVAL as i64)
    })?;
    let caps = verified
        .decide_capabilities(service_path)?
        .into_allowed()
        .map_err(|error| {
            stderr_line(&format!(
                "capability.service: capability resolution failed path={} errno={}",
                service_path,
                error.errno().unwrap_or(0)
            ));
            error
        })?;
    platform::logln!(
        "capability.service: parsed {} caps={}",
        service_path,
        caps.len()
    );
    let logger_endpoint = platform::logger::endpoint().unwrap_or(0);
    let mut args = alloc::vec![logger_endpoint.to_string()];
    let relay = if package_id == SERVICE_MANAGER_PACKAGE_ID {
        let relay = platform::block::Relay::receive(&platform::block::BOOT_KEYS)?;
        relay.append(&mut args, mochios_posix_client::launch_arguments::INHERITED_HANDLE_PREFIX, true);
        let devices = platform::plugkit::forward(&mut args, mochios_posix_client::launch_arguments::INHERITED_HANDLE_PREFIX);
        Some((relay, devices))
    } else {
        None
    };
    let _relay = relay;
    let catalog = crate::image_catalog::Catalog::bootstrap_service(verified.clone(), service_path)?;
    crate::native_bootstrap::spawn(service_path, &args, &catalog, trusted_images, |image| {
        authorize_spawn_image(
            0,
            service_path,
            &verified.identity,
            &caps,
            platform::service::ExecutionClass::Privileged,
            image,
        )
    })
    .map_err(|error| {
        stderr_line(&format!(
            "capability.service: native launch failed path={} errno={}",
            service_path,
            error.errno().unwrap_or(0)
        ));
        error
    })
}

pub(crate) fn start_required_services(
    package_index: &PackageIndex,
    trusted_images: &crate::trusted_images::TrustedImages,
) {
    match spawn_service_by_package(package_index, SIGNATURE_PACKAGE_ID, trusted_images) {
        Ok(pid) => {
            platform::logln!("capability.service: signature.service spawned pid={}", pid);
        }
        Err(err) => {
            stderr_line(&format!(
                "capability.service: signature.service spawn failed errno={}",
                err.errno().unwrap_or(0)
            ));
            platform::logln!(
                "capability.service: signature.service spawn failed errno={}",
                err.errno().unwrap_or(0)
            );
            platform::process::exit(1);
        }
    }
    match spawn_service_by_package(package_index, PACKAGE_PACKAGE_ID, trusted_images) {
        Ok(pid) => {
            platform::logln!("capability.service: package.service spawned pid={}", pid);
        }
        Err(err) => {
            stderr_line(&format!(
                "capability.service: package.service spawn failed errno={}",
                err.errno().unwrap_or(0)
            ));
            platform::logln!(
                "capability.service: package.service spawn failed errno={}",
                err.errno().unwrap_or(0)
            );
            platform::process::exit(1);
        }
    }
    match spawn_service_by_package(package_index, SERVICE_MANAGER_PACKAGE_ID, trusted_images) {
        Ok(pid) => {
            platform::logln!(
                "capability.service: service-manager.service spawned pid={}",
                pid
            );
        }
        Err(err) => {
            stderr_line(&format!(
                "capability.service: service-manager.service spawn failed errno={}",
                err.errno().unwrap_or(0)
            ));
            platform::logln!(
                "capability.service: service-manager.service spawn failed errno={}",
                err.errno().unwrap_or(0)
            );
            platform::process::exit(1);
        }
    }
}
