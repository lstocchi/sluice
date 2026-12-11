//! Configure the guest's virtio-net interface for gvproxy.
//!
//! The libkrunfw kernel is built without `CONFIG_IP_PNP`, so `ip=dhcp` on
//! the kernel command line does nothing, and the guest has no init system
//! to run a DHCP client. gvproxy's virtual network is fixed, though:
//!
//!   subnet 192.168.127.0/24, gateway and DNS 192.168.127.1,
//!   guest address 192.168.127.2
//!
//! so the guest configures it directly before the agent starts. The values
//! match what gvproxy's DHCP server would hand out, which keeps the guest
//! on the same path whether it uses DHCP or not.

use anyhow::{Context as _, Result, bail};
use std::ffi::CString;
use std::fs;
use std::io;
use std::net::Ipv4Addr;
use std::os::fd::{AsRawFd as _, FromRawFd as _, OwnedFd};
use std::path::Path;
use std::time::Duration;

/// gvproxy's default subnet, gateway (also DNS) and guest address.
const GUEST_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 127, 2);
const GATEWAY: Ipv4Addr = Ipv4Addr::new(192, 168, 127, 1);
const NETMASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 0);

/// How long to wait for the virtio-net interface to be probed.
const INTERFACE_WAIT: Duration = Duration::from_secs(2);

/// The request type `libc::ioctl` takes: `c_ulong` with glibc and other
/// GNU-family libcs, `c_int` with musl.
#[cfg(target_env = "musl")]
type Ioctl = libc::c_int;
#[cfg(not(target_env = "musl"))]
type Ioctl = libc::c_ulong;

/// The `SIOC*` constants are `c_ulong` on every Linux libc, so narrow them
/// on musl before passing one to `ioctl`.
#[cfg(target_env = "musl")]
fn ioctl_request(request: libc::c_ulong) -> Ioctl {
    // The kernel's ioctl command is an `unsigned int`, and musl's prototype
    // takes it as a (possibly negative) `c_int`. Truncate to 32 bits and
    // reinterpret the sign, which is exactly what C does for `_IOR`/`_IOW`
    // numbers with bit 31 set.
    #[allow(clippy::cast_possible_truncation)]
    let request = request as u32;
    request.cast_signed()
}

#[cfg(not(target_env = "musl"))]
fn ioctl_request(request: libc::c_ulong) -> Ioctl {
    request
}

/// Brings up loopback, then configures the guest interface, default route
/// and resolver.
#[allow(unsafe_code)] // one socket(2) and one owned-fd conversion, argued inline
pub fn configure() -> Result<()> {
    let name = interface_name()?;
    // SAFETY: one socket(2) call; the fd is owned by `OwnedFd` below.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        bail!(
            "cannot open a socket for network configuration: {}",
            io::Error::last_os_error()
        );
    }
    // SAFETY: the fd is freshly returned by socket(2); nothing else owns it.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let raw = fd.as_raw_fd();

    // The kernel creates `lo` down and nothing in the guest runs `ip link`;
    // without this 127.0.0.1 and ::1 are unreachable to agents and tools.
    bring_up(raw, "lo").context("cannot bring lo up")?;
    set_sockaddr(raw, &name, ioctl_request(libc::SIOCSIFADDR), GUEST_IP)
        .with_context(|| format!("cannot assign {GUEST_IP} to {name}"))?;
    set_sockaddr(raw, &name, ioctl_request(libc::SIOCSIFNETMASK), NETMASK)
        .with_context(|| format!("cannot set the netmask on {name}"))?;
    bring_up(raw, &name).with_context(|| format!("cannot bring {name} up"))?;
    add_default_route(raw, &name).with_context(|| format!("cannot route through {GATEWAY}"))?;
    write_resolver().context("cannot write /etc/resolv.conf")?;
    eprintln!("sluice-guest: network {name} {GUEST_IP}/24 via {GATEWAY} (DNS {GATEWAY})");
    Ok(())
}

/// The virtio-net interface: `eth0` when the kernel named it so, otherwise
/// the first interface backed by a device. The device may appear a moment
/// after PID 1 starts, so poll briefly.
fn interface_name() -> Result<String> {
    let deadline = std::time::Instant::now() + INTERFACE_WAIT;
    loop {
        if let Ok(entries) = fs::read_dir("/sys/class/net") {
            let mut names: Vec<String> = entries
                .flatten()
                // The directory also holds regular files such as
                // `bonding_masters`; a netdev is always a directory.
                .filter(|entry| entry.path().is_dir())
                .map(|entry| entry.file_name().to_string_lossy().into_owned())
                .filter(|name| name != "lo")
                .collect();
            names.sort();
            if let Some(eth0) = names.iter().find(|name| name.as_str() == "eth0") {
                return Ok(eth0.clone());
            }
            // Built-in tunnels (`sit0`, `tunl0`, ...) are netdevs with no
            // `device` link, so waiting for one avoids configuring a tunnel
            // while virtio-net is still being probed.
            if let Some(device) = names.iter().find(|name| has_device_link(name)) {
                return Ok(device.clone());
            }
        }
        if std::time::Instant::now() >= deadline {
            bail!("no virtio-net interface appeared in /sys/class/net");
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Whether `/sys/class/net/<name>` is backed by a real device (virtio-net
/// included). Loopback and virtual netdevs have no `device` link.
fn has_device_link(name: &str) -> bool {
    Path::new("/sys/class/net")
        .join(name)
        .join("device")
        .exists()
}

/// Builds an `ifreq` with the interface name and a zeroed union.
#[allow(unsafe_code)] // one zeroed ifreq, argued inline
fn ifreq(name: &str) -> Result<libc::ifreq> {
    if name.len() >= libc::IFNAMSIZ {
        bail!("interface name is too long: {name}");
    }
    // SAFETY: an all-zero ifreq is valid (the name is filled below).
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    for (slot, byte) in req.ifr_name.iter_mut().zip(name.bytes()) {
        *slot = byte.cast_signed();
    }
    Ok(req)
}

fn sockaddr_in(ip: Ipv4Addr) -> libc::sockaddr_in {
    libc::sockaddr_in {
        sin_family: libc::sa_family_t::try_from(libc::AF_INET)
            .expect("AF_INET fits in sa_family_t"),
        sin_port: 0,
        sin_addr: libc::in_addr {
            // `s_addr` holds the address bytes in network order, so the
            // host-native interpretation of the octets is what goes here.
            // (`from_be_bytes` would byte-swap them on little-endian.)
            s_addr: u32::from_ne_bytes(ip.octets()),
        },
        sin_zero: [0; 8],
    }
}

/// Assigns an IPv4 address or netmask. Both ioctls read the same union
/// storage, so `ifru_addr` is used for either.
#[allow(unsafe_code)] // one ioctl(2) with an address, argued inline
fn set_sockaddr(fd: i32, name: &str, request: Ioctl, ip: Ipv4Addr) -> Result<()> {
    let mut req = ifreq(name)?;
    // SAFETY: sockaddr_in and sockaddr are both 16 bytes; the kernel reads
    // the sockaddr view of the same union storage.
    req.ifr_ifru.ifru_addr =
        unsafe { std::mem::transmute::<libc::sockaddr_in, libc::sockaddr>(sockaddr_in(ip)) };
    // SAFETY: the request reads the `ifreq` behind a valid pointer.
    if unsafe { libc::ioctl(fd, request, &raw mut req) } < 0 {
        return Err(io::Error::last_os_error()).context("ioctl failed");
    }
    Ok(())
}

/// Sets `IFF_UP`. `IFF_RUNNING` is operational carrier state: the kernel
/// ignores it in `SIOCSIFFLAGS` and derives it from the link.
#[allow(unsafe_code)] // two ioctl(2) calls, argued inline
fn bring_up(fd: i32, name: &str) -> Result<()> {
    let mut req = ifreq(name)?;
    // SAFETY: SIOCGIFFLAGS writes the flags field of the ifreq.
    if unsafe { libc::ioctl(fd, ioctl_request(libc::SIOCGIFFLAGS), &raw mut req) } < 0 {
        return Err(io::Error::last_os_error()).context("SIOCGIFFLAGS failed");
    }
    // SAFETY: we just read the whole union from the kernel; reading the
    // flags member is the same storage.
    let flags = unsafe { req.ifr_ifru.ifru_flags };
    let up: libc::c_short = libc::IFF_UP.try_into().expect("IFF_UP fits in c_short");
    req.ifr_ifru.ifru_flags = flags | up;
    // SAFETY: SIOCSIFFLAGS reads the flags field of the ifreq.
    if unsafe { libc::ioctl(fd, ioctl_request(libc::SIOCSIFFLAGS), &raw const req) } < 0 {
        return Err(io::Error::last_os_error()).context("SIOCSIFFLAGS failed");
    }
    Ok(())
}

/// Adds `default via 192.168.127.1 dev <name>`. An existing route is not an
/// error, so a reboot path is idempotent.
#[allow(unsafe_code)] // one SIOCADDRT ioctl, argued inline
fn add_default_route(fd: i32, name: &str) -> Result<()> {
    let mut route: libc::rtentry = unsafe { std::mem::zeroed() };
    let gateway = sockaddr_in(GATEWAY);
    let any = sockaddr_in(Ipv4Addr::UNSPECIFIED);
    // SAFETY: sockaddr_in and sockaddr are both 16 bytes; rtentry stores
    // the sockaddr view of the same fields on this platform.
    route.rt_gateway = unsafe { std::mem::transmute::<libc::sockaddr_in, libc::sockaddr>(gateway) };
    route.rt_dst = unsafe { std::mem::transmute::<libc::sockaddr_in, libc::sockaddr>(any) };
    route.rt_genmask = unsafe { std::mem::transmute::<libc::sockaddr_in, libc::sockaddr>(any) };
    route.rt_flags = libc::RTF_UP | libc::RTF_GATEWAY;
    let device = CString::new(name).context("interface name contains a NUL")?;
    route.rt_dev = device.as_ptr().cast_mut();
    // SAFETY: SIOCADDRT reads the rtentry and its embedded sockaddr
    // values; all of them are initialized above.
    if unsafe { libc::ioctl(fd, ioctl_request(libc::SIOCADDRT), &raw mut route) } < 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(libc::EEXIST) {
            return Err(error).context("SIOCADDRT failed");
        }
    }
    Ok(())
}

/// Points the resolver at gvproxy's built-in DNS. Images that ship a
/// dangling symlink (systemd-resolved) get a regular file instead.
fn write_resolver() -> Result<()> {
    let path = Path::new("/etc/resolv.conf");
    if let Some(directory) = path.parent() {
        fs::create_dir_all(directory)
            .with_context(|| format!("cannot create {}", directory.display()))?;
    }
    let _ = fs::remove_file(path);
    fs::write(path, format!("nameserver {GATEWAY}\n"))
        .with_context(|| format!("cannot write {}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sockaddr_addresses_are_in_network_byte_order() {
        let address = sockaddr_in(Ipv4Addr::new(192, 168, 127, 2));
        assert_eq!(
            address.sin_family,
            libc::sa_family_t::try_from(libc::AF_INET).unwrap()
        );
        // The u32's in-memory bytes must be the address octets.
        assert_eq!(address.sin_addr.s_addr.to_ne_bytes(), [192, 168, 127, 2]);
        assert_eq!(address.sin_port, 0);
        assert_eq!(address.sin_zero, [0; 8]);
    }

    #[test]
    fn interface_names_are_nul_terminated() {
        let req = ifreq("eth0").unwrap();
        let name: Vec<u8> = req
            .ifr_name
            .iter()
            .map(|byte| byte.cast_unsigned())
            .take_while(|byte| *byte != 0)
            .collect();
        assert_eq!(name, b"eth0");
        assert!(ifreq(&"x".repeat(libc::IFNAMSIZ)).is_err());
    }
}
