use mochi_user_platform as platform;
use mochios_net_device_protocol::{
    HTTP_READ_RESULT_BASE_LEN, Header, HttpFailure, MAX_HTTP_CONTENT_TYPE_LEN,
    MAX_HTTP_IPC_DATA_LEN, MAX_HTTP_URL_LEN, MAX_TCP_IO_LEN, Opcode, PING_RESULT_LEN,
    SECURITY_STATISTICS_LEN, STACK_STATISTICS_LEN, TlsFailure, decode_empty, decode_http_close,
    decode_http_read, decode_http_request, decode_ping, decode_tcp_close, decode_tcp_connect,
    decode_tcp_receive, decode_tcp_send, decode_tls_close, decode_tls_connect, decode_tls_receive,
    decode_tls_send, encode_http_read_result, encode_http_request_result, encode_ping_result,
    encode_security_statistics, encode_stack_statistics, encode_tcp_connect_result,
    encode_tcp_io_result, encode_tcp_receive_result, encode_tls_connect_result,
    encode_tls_io_result, encode_tls_receive_result,
};
use mochios_network_stack::parse_ipv4_literal;

use crate::driver::DriverClient;
use crate::http::HttpManager;
use crate::stack::NetworkStack;
use crate::tls::TlsManager;

const START_TIMEOUT: u64 = 5_000;
const IPC_BUFFER_LEN: usize =
    48 + MAX_HTTP_URL_LEN + MAX_HTTP_CONTENT_TYPE_LEN + MAX_HTTP_IPC_DATA_LEN;

pub(crate) fn run() -> ! {
    platform::logln!("network.service: start");
    let ready = platform::service_ready::take_bootstrap_target();
    let mut authority = crate::datagram_authority::Server::new();
    let mut streams = crate::stream_provider::Server::new(authority.control_endpoint());
    let mut dns_objects = crate::resolver_provider::Server::new(authority.control_endpoint());
    let now = platform::time::ticks().unwrap_or(0);
    let driver = match DriverClient::connect(now.saturating_add(START_TIMEOUT)) {
        Ok(driver) => driver,
        Err(errno) => {
            let _ = platform::logger::write_status_fmt(format_args!(
                "network.service: virtio-net driver unavailable errno={}\n",
                errno
            ));
            unavailable(ready, errno, authority, streams, dns_objects)
        }
    };
    let xid = match platform::service_ready::generate_token() {
        Ok(value) => value as u32,
        Err(error) => {
            platform::logln!("network.service: DHCP entropy unavailable");
            unavailable(ready, error.raw() as u64, authority, streams, dns_objects)
        }
    };
    let mut stack = match NetworkStack::new(driver, xid) {
        Ok(stack) => stack,
        Err(errno) => {
            let _ = platform::logger::write_status_fmt(format_args!(
                "network.service: interface query failed errno={}\n",
                errno
            ));
            unavailable(ready, errno, authority, streams, dns_objects)
        }
    };
    let info = stack.info();
    let driver_name_length = info
        .driver_name
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(info.driver_name.len());
    let driver_name =
        core::str::from_utf8(&info.driver_name[..driver_name_length]).unwrap_or("invalid");
    platform::logln!(
        "network.service: interface id={} mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} link={} mtu={} driver={} device={:#x}",
        info.interface_id,
        info.mac[0],
        info.mac[1],
        info.mac[2],
        info.mac[3],
        info.mac[4],
        info.mac[5],
        info.link_up,
        info.mtu,
        driver_name,
        info.device_id
    );
    if let Err(errno) = stack.start(now) {
        let _ = platform::logger::write_status_fmt(format_args!(
            "network.service: DHCP startup deferred errno={}\n",
            errno
        ));
    }
    notify_ready(ready, 0, &authority);
    let mut tls = TlsManager::new();
    let mut http = HttpManager::new();
    let mut dns_replies = crate::resolver_rpc::Replies::new();

    let mut request = [0u8; IPC_BUFFER_LEN];
    let mut response = [0u8; IPC_BUFFER_LEN];
    let mut last_receive_error = None;
    loop {
        let now = platform::time::ticks().unwrap_or(0);
        http.reap(now);
        tls.reap(&mut stack);
        stack.tick(now);
        let mut received = false;
        for _ in 0..32 {
            match stack.poll_receive(now) {
                Ok(true) => received = true,
                Ok(false) | Err(_) => break,
            }
        }
        authority.pump_datagrams(&mut stack, now);
        streams.pump(now, &mut stack.tcp);
        stack.pump_dns(now);
        dns_replies.pump(&mut stack, crate::reply::send);
        dns_objects.pump(&mut stack, now);
        let mut handles = platform::ipc::IpcObjectHandles::default();
        let Some(message) = receive_request(&mut request, &mut handles, &mut last_receive_error)
        else {
            // Give consumers a turn, then flush window updates and continue
            // draining bursts. Retain the timer backoff on an empty interface.
            if received {
                platform::thread::yield_now();
            } else {
                idle();
            }
            continue;
        };

        let length = (message & 0xffff_ffff) as usize;
        let sender = message >> 32;
        if let Some(bytes) = request.get(..length)
            && !crate::interfaces::dispatch(sender, bytes, &handles, &mut response, |out| {
                crate::interfaces::encode(Some((stack.info(), stack.configuration())), out)
            })
            && !streams.dispatch(sender, bytes, &handles, now, &mut stack.tcp)
            && !authority.dispatch_datagram(sender, bytes, &handles, &mut stack, now)
            && !dns_objects.dispatch(sender, bytes, &handles, &mut stack, now)
            && !authority.dispatch(sender, bytes, &handles)
            && handles.count == 0
            && matches!(
                handles.delivery_flags,
                0 | mnu_abi::IPC_DELIVERY_ENDPOINT_HANDLE
            )
        {
            if !dns_replies.dispatch(
                &mut stack,
                sender,
                bytes,
                now,
                |sender| authorized(sender, Opcode::ResolveIpv4),
                crate::reply::send,
            ) && let Some(length) = handle(
                &mut stack,
                &mut tls,
                &mut http,
                sender,
                bytes,
                &mut response,
                now,
            ) {
                crate::reply::send(sender, &response[..length]);
            }
        }
        close_received(&handles);
    }
}

fn handle(
    stack: &mut NetworkStack,
    tls: &mut TlsManager,
    http: &mut HttpManager,
    sender: u64,
    request: &[u8],
    reply: &mut [u8],
    now: u64,
) -> Option<usize> {
    let header = Header::decode(request).ok()?;
    if !authorized(sender, header.opcode) {
        return crate::status::permission_denied(header, reply);
    }
    match header.opcode {
        Opcode::Ping => {
            let (request_id, target) = decode_ping(request).ok()?;
            let (status, rtt) = match stack.ping(target, now) {
                Ok(rtt) => (0, rtt),
                Err(errno) => (crate::status::failure_status(errno), 0),
            };
            encode_ping_result(request_id, status, rtt, &mut reply[..PING_RESULT_LEN]).ok()
        }
        Opcode::GetStackStatistics => {
            let request_id = decode_empty(Opcode::GetStackStatistics, request).ok()?;
            let mut stats = stack.statistics();
            if let Ok(device) = stack.driver_statistics() {
                stats.rx_errors = stats.rx_errors.saturating_add(device.rx_errors);
                stats.rx_dropped = stats.rx_dropped.saturating_add(device.rx_dropped);
                stats.tx_errors = stats.tx_errors.saturating_add(device.tx_errors);
                stats.tx_dropped = stats.tx_dropped.saturating_add(device.tx_dropped);
            }
            encode_stack_statistics(request_id, stats, &mut reply[..STACK_STATISTICS_LEN]).ok()
        }
        Opcode::GetSecurityStatistics => {
            let request_id = decode_empty(Opcode::GetSecurityStatistics, request).ok()?;
            let mut statistics = tls.statistics();
            http.add_statistics(&mut statistics);
            encode_security_statistics(
                request_id,
                statistics,
                &mut reply[..SECURITY_STATISTICS_LEN],
            )
            .ok()
        }
        Opcode::TcpConnect => {
            let (request_id, timeout, port, host) = decode_tcp_connect(request).ok()?;
            let random = match platform::service_ready::generate_token() {
                Ok(value) => value,
                Err(error) => {
                    return encode_tcp_connect_result(
                        request_id,
                        crate::status::failure_status(error.raw() as u64),
                        0,
                        [0; 4],
                        port,
                        reply,
                    )
                    .ok();
                }
            };
            let address = match parse_ipv4_literal(host) {
                Some(address) => Ok(address),
                None => stack
                    .resolve_ipv4(host, now, u64::from(timeout))
                    .map(|result| result.0),
            };
            let (status, handle, address) = match address {
                Ok(address) => match stack.tcp_connect(
                    sender,
                    address,
                    port,
                    now,
                    u64::from(timeout),
                    random.rotate_left(29),
                ) {
                    Ok(handle) => (0, handle, address),
                    Err(errno) => (crate::status::failure_status(errno), 0, address),
                },
                Err(errno) => (crate::status::failure_status(errno), 0, [0; 4]),
            };
            encode_tcp_connect_result(request_id, status, handle, address, port, reply).ok()
        }
        Opcode::TcpSend => {
            let (request_id, handle, timeout, data) = decode_tcp_send(request).ok()?;
            let (status, transferred) =
                match stack.tcp_send(sender, handle, data, now, u64::from(timeout)) {
                    Ok(transferred) => (0, transferred as u32),
                    Err(errno) => (crate::status::failure_status(errno), 0),
                };
            encode_tcp_io_result(
                Opcode::TcpSendResult,
                request_id,
                status,
                transferred,
                reply,
            )
            .ok()
        }
        Opcode::TcpReceive => {
            let (request_id, handle, timeout, maximum) = decode_tcp_receive(request).ok()?;
            let maximum = maximum as usize;
            let mut received = [0u8; MAX_TCP_IO_LEN];
            let (status, length, closed) = match stack.tcp_receive(
                sender,
                handle,
                &mut received[..maximum],
                now,
                u64::from(timeout),
            ) {
                Ok((length, closed)) => (0, length, closed),
                Err(errno) => (crate::status::failure_status(errno), 0, false),
            };
            encode_tcp_receive_result(request_id, status, closed, &received[..length], reply).ok()
        }
        Opcode::TcpClose => {
            let (request_id, handle, timeout) = decode_tcp_close(request).ok()?;
            let status = match stack.tcp_close(sender, handle, now, u64::from(timeout)) {
                Ok(()) => 0,
                Err(errno) => crate::status::failure_status(errno),
            };
            encode_tcp_io_result(Opcode::TcpCloseResult, request_id, status, 0, reply).ok()
        }
        Opcode::TlsConnect => {
            let (request_id, timeout, port, hostname) = decode_tls_connect(request).ok()?;
            match tls.connect(stack, sender, hostname, port, now, u64::from(timeout)) {
                Ok(connection) => {
                    platform::logln!(
                        "network.service: TLS established host={} version={:#06x} cipher={:#06x}",
                        connection.hostname,
                        connection.protocol_version,
                        connection.cipher_suite
                    );
                    encode_tls_connect_result(
                        request_id,
                        0,
                        TlsFailure::None,
                        connection.handle,
                        connection.address,
                        connection.port,
                        connection.protocol_version,
                        connection.cipher_suite,
                        &connection.hostname,
                        &connection.certificate.subject,
                        &connection.certificate.issuer,
                        connection.certificate.not_before,
                        connection.certificate.not_after,
                        reply,
                    )
                    .ok()
                }
                Err(error) => {
                    platform::logln!(
                        "network.service: TLS connect failed host={} failure={:?}",
                        hostname,
                        error.failure
                    );
                    encode_tls_connect_result(
                        request_id,
                        crate::status::failure_status(error.errno),
                        error.failure,
                        0,
                        [0; 4],
                        port,
                        0,
                        0,
                        hostname,
                        "",
                        "",
                        0,
                        0,
                        reply,
                    )
                    .ok()
                }
            }
        }
        Opcode::TlsSend => {
            let (request_id, connection, timeout, data) = decode_tls_send(request).ok()?;
            let (status, failure, transferred) =
                match tls.send(stack, sender, connection, data, now, u64::from(timeout)) {
                    Ok(transferred) => (0, TlsFailure::None, transferred as u32),
                    Err(error) => (crate::status::failure_status(error.errno), error.failure, 0),
                };
            encode_tls_io_result(
                Opcode::TlsSendResult,
                request_id,
                status,
                failure,
                connection,
                transferred,
                reply,
            )
            .ok()
        }
        Opcode::TlsReceive => {
            let (request_id, connection, timeout, maximum) = decode_tls_receive(request).ok()?;
            let mut received = [0u8; MAX_TCP_IO_LEN];
            let (status, failure, length, closed) = match tls.receive(
                stack,
                sender,
                connection,
                &mut received[..maximum as usize],
                now,
                u64::from(timeout),
            ) {
                Ok((length, closed)) => (0, TlsFailure::None, length, closed),
                Err(error) => (
                    crate::status::failure_status(error.errno),
                    error.failure,
                    0,
                    false,
                ),
            };
            encode_tls_receive_result(
                request_id,
                status,
                failure,
                connection,
                closed,
                &received[..length],
                reply,
            )
            .ok()
        }
        Opcode::TlsClose => {
            let (request_id, connection, timeout) = decode_tls_close(request).ok()?;
            let (status, failure) =
                match tls.close(stack, sender, connection, now, u64::from(timeout)) {
                    Ok(()) => (0, TlsFailure::None),
                    Err(error) => (crate::status::failure_status(error.errno), error.failure),
                };
            encode_tls_io_result(
                Opcode::TlsCloseResult,
                request_id,
                status,
                failure,
                connection,
                0,
                reply,
            )
            .ok()
        }
        Opcode::HttpRequest => {
            let request = decode_http_request(request).ok()?;
            match http.request(
                stack,
                tls,
                sender,
                request.method,
                request.url,
                request.content_type,
                request.if_none_match,
                request.range,
                request.body,
                now,
                u64::from(request.timeout_ms),
            ) {
                Ok(response) => encode_http_request_result(
                    request.request_id,
                    0,
                    HttpFailure::None,
                    response.status_code,
                    response.handle,
                    response.body_length,
                    response.headers_length,
                    &response.content_type,
                    reply,
                )
                .ok(),
                Err(error) => encode_http_request_result(
                    request.request_id,
                    crate::status::failure_status(error.errno),
                    error.failure,
                    0,
                    0,
                    0,
                    0,
                    "",
                    reply,
                )
                .ok(),
            }
        }
        Opcode::HttpRead => {
            let (request_id, handle, maximum, stream) = decode_http_read(request).ok()?;
            let mut data = [0u8; MAX_HTTP_IPC_DATA_LEN];
            let (status, failure, length, complete) =
                match http.read(sender, handle, stream, maximum as usize, &mut data, now) {
                    Ok((length, complete)) => (0, HttpFailure::None, length, complete),
                    Err(error) => (
                        crate::status::failure_status(error.errno),
                        error.failure,
                        0,
                        false,
                    ),
                };
            encode_http_read_result(
                request_id,
                Opcode::HttpReadResult,
                status,
                failure,
                handle,
                complete,
                &data[..length],
                reply,
            )
            .ok()
        }
        Opcode::HttpClose => {
            let (request_id, handle) = decode_http_close(request).ok()?;
            let (status, failure) = match http.close(sender, handle) {
                Ok(()) => (0, HttpFailure::None),
                Err(error) => (crate::status::failure_status(error.errno), error.failure),
            };
            encode_http_read_result(
                request_id,
                Opcode::HttpCloseResult,
                status,
                failure,
                handle,
                true,
                &[],
                &mut reply[..HTTP_READ_RESULT_BASE_LEN],
            )
            .ok()
        }
        _ => None,
    }
}

fn authorized(sender: u64, opcode: Opcode) -> bool {
    let capability = if matches!(
        opcode,
        Opcode::HttpRequest | Opcode::HttpRead | Opcode::HttpClose
    ) {
        "net.http.request"
    } else if matches!(
        opcode,
        Opcode::TlsConnect | Opcode::TlsSend | Opcode::TlsReceive | Opcode::TlsClose
    ) {
        "net.tls.connect"
    } else {
        "net.connect"
    };
    platform::capability::check_thread(sender, capability) == Ok(1)
}

fn unavailable(
    ready: Option<platform::service_ready::Target>,
    errno: u64,
    mut authority: crate::datagram_authority::Server,
    mut streams: crate::stream_provider::Server,
    mut dns_objects: crate::resolver_provider::Server<crate::resolver::Query>,
) -> ! {
    let status = crate::status::failure_status(errno);
    notify_ready(ready, status, &authority);
    let mut backend = crate::datagram::Loopback::new();
    let mut dns_backend = crate::resolver_backend::Unavailable;
    let mut stream_backend = crate::stream::Transport::new();
    let mut request = [0u8; IPC_BUFFER_LEN];
    let mut response = [0u8; IPC_BUFFER_LEN];
    let mut last_receive_error = None;
    loop {
        let now = platform::time::ticks().unwrap_or(0);
        streams.pump(now, &mut stream_backend);
        authority.pump_datagrams(&mut backend, 0);
        dns_objects.pump(&mut dns_backend, now);
        let mut handles = platform::ipc::IpcObjectHandles::default();
        let Some(message) = receive_request(&mut request, &mut handles, &mut last_receive_error)
        else {
            idle();
            continue;
        };

        let length = (message & 0xffff_ffff) as usize;
        let sender = message >> 32;
        if let Some(bytes) = request.get(..length)
            && !crate::interfaces::dispatch(sender, bytes, &handles, &mut response, |out| {
                crate::interfaces::encode(None, out)
            })
            && !streams.dispatch(sender, bytes, &handles, now, &mut stream_backend)
            && !authority.dispatch_datagram(sender, bytes, &handles, &mut backend, 0)
            && !dns_objects.dispatch(sender, bytes, &handles, &mut dns_backend, now)
            && !authority.dispatch(sender, bytes, &handles)
            && handles.count == 0
            && matches!(
                handles.delivery_flags,
                0 | mnu_abi::IPC_DELIVERY_ENDPOINT_HANDLE
            )
            && let Ok(header) = Header::decode(bytes)
        {
            let length = if authorized(sender, header.opcode) {
                crate::status::unavailable(header, status, &mut response)
            } else {
                crate::status::permission_denied(header, &mut response)
            };
            if let Some(length) = length {
                crate::reply::send(sender, &response[..length]);
            }
        }
        close_received(&handles);
    }
}

fn receive_request(
    request: &mut [u8],
    handles: &mut platform::ipc::IpcObjectHandles,
    last_error: &mut Option<i64>,
) -> Option<u64> {
    let result = match platform::ipc::try_wait_object_handles(request, handles) {
        Ok(message) => Some(message),
        Err(error) if error.native_error() == Some(mochi_user_syscall::NativeError::NotReady) => {
            None
        }
        Err(error) => {
            // 同じ障害が続いてもポーリングのたびにログを出さない。
            if last_error.replace(error.raw()) != Some(error.raw()) {
                let _ = platform::logger::write_status_fmt(format_args!(
                    "network.service: IPC receive failed status={}\n",
                    error.raw()
                ));
            }
            return None;
        }
    };
    *last_error = None;
    result
}

fn idle() {
    // 空キューと受信失敗のどちらでも、再試行まで短時間待機する。
    if platform::thread::sleep_milliseconds(2).is_err() {
        platform::thread::yield_now();
    }
}

fn close_received(handles: &platform::ipc::IpcObjectHandles) {
    for item in handles.handles.iter().take(handles.count as usize) {
        let _ = platform::handle::close(item.handle);
    }
}

// Endpoint availability is independent of interface readiness. In no-NIC mode
// this same endpoint still serves explicitly authorized loopback resources.
fn notify_ready(
    target: Option<platform::service_ready::Target>,
    status: i32,
    authority: &crate::datagram_authority::Server,
) {
    if let Some(target) = target {
        if let Some(endpoint) = authority.control_endpoint() {
            let rights = mnu_abi::HANDLE_RIGHT_SEND
                | mnu_abi::HANDLE_RIGHT_DUPLICATE
                | mnu_abi::HANDLE_RIGHT_TRANSFER;
            let _ = platform::service_ready::notify_handle(target, status, endpoint, rights);
        } else {
            let _ = platform::service_ready::notify(target, if status == 0 { -5 } else { status });
        }
    }
}
