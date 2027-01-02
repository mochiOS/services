// Built into both discovery and network.service. A process name is only
// a lookup hint. Authorization always requires its measured package identity.
pub(crate) struct Provider {
    pub(crate) package: &'static str,
    pub(crate) process: &'static str,
}

pub(crate) const PROVIDERS: &[Provider] = &[
    Provider {
        package: "org.mochios.network.virtio-net",
        process: "virtio-net.driver",
    },
];
