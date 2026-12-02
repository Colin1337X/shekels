use crate::{entropy, note, wire};
use std::{panic::catch_unwind, slice};

#[repr(C)]
pub struct Fields {
    kind: u8,
    id: wire::Id,
    anchor: [u8; note::DIGEST_LEN],
    nullifiers: [[u8; note::DIGEST_LEN]; 2],
    outputs: [[u8; note::DIGEST_LEN]; 2],
}

#[unsafe(no_mangle)]
unsafe extern "C" fn swift_check(
    bytes: *const u8,
    len: usize,
    network: *const u8,
    treasury: *const u8,
    fields: *mut Fields,
) -> i32 {
    if len == 0
        || len > wire::MAX_TX
        || bytes.is_null()
        || network.is_null()
        || treasury.is_null()
        || fields.is_null()
    {
        return 0;
    }
    let result = catch_unwind(|| {
        // The C server passes only its bounded request buffer and fixed-size ledger keys.
        let bytes = unsafe { slice::from_raw_parts(bytes, len) };
        let network = unsafe { slice::from_raw_parts(network, wire::ID_LEN) }
            .try_into()
            .unwrap();
        let treasury = unsafe { slice::from_raw_parts(treasury, wire::TREASURY_LEN) };
        let tx = wire::Tx::parse_versioned(bytes)?;
        tx.verify(network, treasury)?;
        Ok::<_, &'static str>(Fields {
            kind: tx.kind,
            id: tx.id(network),
            anchor: note::encode(tx.root),
            nullifiers: tx.nullifiers.map(note::encode),
            outputs: tx.outputs.map(note::encode),
        })
    });
    if let Ok(Ok(value)) = result {
        unsafe {
            fields.write(value);
        }
        1
    } else {
        0
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn swift_branch(left: *const u8, right: *const u8, out: *mut u8) -> i32 {
    if left.is_null() || right.is_null() || out.is_null() {
        return 0;
    }
    let left = note::decode(unsafe { slice::from_raw_parts(left, note::DIGEST_LEN) });
    let right = note::decode(unsafe { slice::from_raw_parts(right, note::DIGEST_LEN) });
    if let (Ok(left), Ok(right)) = (left, right) {
        let bytes = note::encode(note::branch(left, right));
        unsafe {
            out.copy_from_nonoverlapping(bytes.as_ptr(), bytes.len());
        }
        1
    } else {
        0
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn swift_network(out: *mut u8) -> i32 {
    if out.is_null() {
        return 0;
    }
    if let Ok(network) = entropy::<{ wire::ID_LEN }>() {
        unsafe {
            out.copy_from_nonoverlapping(network.as_ptr(), network.len());
        }
        1
    } else {
        0
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn swift_chain(
    previous: *const u8,
    network: *const u8,
    seq: u32,
    txid: *const u8,
    root: *const u8,
    out: *mut u8,
) {
    // Each fixed-size buffer is supplied by the C ledger. Only out may alias previous.
    let previous = unsafe { slice::from_raw_parts(previous, wire::ID_LEN) }
        .try_into()
        .unwrap();
    let network = unsafe { slice::from_raw_parts(network, wire::ID_LEN) }
        .try_into()
        .unwrap();
    let txid = unsafe { slice::from_raw_parts(txid, wire::ID_LEN) }
        .try_into()
        .unwrap();
    let root = unsafe { slice::from_raw_parts(root, note::DIGEST_LEN) }
        .try_into()
        .unwrap();
    let hash = wire::history_step(previous, network, seq, txid, root);
    unsafe {
        out.copy_from_nonoverlapping(hash.as_ptr(), hash.len());
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn swift_witness_auth(
    secret: *const u8,
    bytes: *const u8,
    len: usize,
    out: *mut u8,
) {
    let key = unsafe { slice::from_raw_parts(secret, 32) };
    let bytes = unsafe { slice::from_raw_parts(bytes, len) };
    let mut mac = zeroize::Zeroizing::new([0; 32]);
    hkdf::Hkdf::<sha2::Sha512>::new(Some(b"SWIFT-PQ/SHKL/witness-request/v1"), key)
        .expand(bytes, mac.as_mut())
        .expect("fixed witness MAC length");
    unsafe {
        out.copy_from_nonoverlapping(mac.as_ptr(), mac.len());
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn swift_witness_sign(
    seed: *const u8,
    bytes: *const u8,
    len: usize,
    out: *mut u8,
) -> i32 {
    use ml_dsa::{MlDsa87, Signature, Signer, SigningKey};
    let result = catch_unwind(|| {
        let seed = ml_dsa::Seed::try_from(unsafe { slice::from_raw_parts(seed, 32) }).ok()?;
        let seed = zeroize::Zeroizing::new(seed);
        let bytes = unsafe { slice::from_raw_parts(bytes, len) };
        let message = [b"SWIFT-PQ/SHKL/witness-response/v1".as_slice(), bytes].concat();
        let key = SigningKey::<MlDsa87>::from_seed(&seed);
        let signature: Signature<MlDsa87> = key.try_sign(&message).ok()?;
        let signature = signature.encode();
        unsafe {
            out.copy_from_nonoverlapping(signature.as_ptr(), signature.len());
        }
        Some(())
    });
    i32::from(matches!(result, Ok(Some(()))))
}

#[unsafe(no_mangle)]
unsafe extern "C" fn swift_witness_verify(
    key: *const u8,
    bytes: *const u8,
    len: usize,
    signature: *const u8,
) -> i32 {
    use ml_dsa::{EncodedVerifyingKey, MlDsa87, Signature, Verifier, VerifyingKey};
    let result = catch_unwind(|| {
        let key = EncodedVerifyingKey::<MlDsa87>::try_from(unsafe {
            slice::from_raw_parts(key, wire::TREASURY_LEN)
        })
        .ok()?;
        let signature = Signature::<MlDsa87>::try_from(unsafe {
            slice::from_raw_parts(signature, wire::SIGNATURE_LEN)
        })
        .ok()?;
        let bytes = unsafe { slice::from_raw_parts(bytes, len) };
        let message = [b"SWIFT-PQ/SHKL/witness-response/v1".as_slice(), bytes].concat();
        VerifyingKey::<MlDsa87>::decode(&key)
            .verify(&message, &signature)
            .ok()
    });
    i32::from(matches!(result, Ok(Some(()))))
}

#[unsafe(no_mangle)]
unsafe extern "C" fn swift_witness_exchange(
    port: u16,
    request: *const u8,
    request_len: usize,
    response: *mut u8,
    response_len: usize,
) -> i32 {
    use std::io::{Read, Write};
    use std::net::{Ipv4Addr, SocketAddr, TcpStream};
    use std::time::{Duration, Instant};

    const HEADER_LIMIT: usize = 8192;
    const BODY_LIMIT: usize = 8192;
    if request_len > 1024 || response_len > BODY_LIMIT || request.is_null() || response.is_null() {
        return 0;
    }
    let request = unsafe { slice::from_raw_parts(request, request_len) };
    let result = (|| {
        let endpoint = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let limit = Duration::from_secs(3);
        let deadline = Instant::now() + limit;
        let mut stream = TcpStream::connect_timeout(&endpoint, limit).ok()?;
        let header = format!(
            "POST /v1/witness HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/octet-stream\r\nContent-Length: {request_len}\r\nConnection: close\r\n\r\n"
        );
        let mut data = [header.as_bytes(), request].concat();
        let mut written = 0;
        while written < data.len() {
            stream
                .set_write_timeout(Some(deadline.checked_duration_since(Instant::now())?))
                .ok()?;
            let count = stream.write(&data[written..]).ok()?;
            if count == 0 {
                return None;
            }
            written += count;
        }
        data.clear();
        let mut chunk = [0u8; 4096];
        let mut start = None;
        loop {
            stream
                .set_read_timeout(Some(deadline.checked_duration_since(Instant::now())?))
                .ok()?;
            let count = stream.read(&mut chunk).ok()?;
            if count == 0 {
                return None;
            }
            data.extend_from_slice(&chunk[..count]);
            if data.len() > HEADER_LIMIT + response_len {
                return None;
            }
            if start.is_none() {
                if let Some(end) = data.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
                    if end > HEADER_LIMIT {
                        return None;
                    }
                    let header = std::str::from_utf8(&data[..end]).ok()?;
                    let mut lines = header.split("\r\n");
                    let status = lines.next()?;
                    if !status.starts_with("HTTP/1.1 200 ") && !status.starts_with("HTTP/1.0 200 ")
                    {
                        return None;
                    }
                    let mut length = None;
                    for line in lines {
                        let (name, value) = line.split_once(':')?;
                        if name.eq_ignore_ascii_case("content-length") {
                            if length.is_some() {
                                return None;
                            }
                            length = Some(value.trim().parse::<usize>().ok()?);
                        } else if name.eq_ignore_ascii_case("transfer-encoding")
                            || name.eq_ignore_ascii_case("content-encoding")
                        {
                            return None;
                        }
                    }
                    if length != Some(response_len) {
                        return None;
                    }
                    start = Some(end + 4);
                } else if data.len() > HEADER_LIMIT {
                    return None;
                }
            }
            if let Some(body) = start {
                let length = data.len() - body;
                if length > response_len {
                    return None;
                }
                if length == response_len {
                    unsafe {
                        response.copy_from_nonoverlapping(data[body..].as_ptr(), response_len);
                    }
                    return Some(());
                }
            }
        }
    })();
    i32::from(result.is_some())
}
