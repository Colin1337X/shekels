use serde::Deserialize;
use serde_json::{Value, json};
use std::{cell::RefCell, slice};
use zeroize::Zeroizing;

use crate::{
    Result,
    wallet::{self, Checkpoint, Pending, Vault, Wallet},
    wire::{self, Address},
};

thread_local! {
    static STATE: RefCell<Option<Wallet>> = const { RefCell::new(None) };
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Request {
    Create {
        origin: String,
        network: String,
        treasury: String,
        password: String,
        pin: String,
    },
    Open {
        vault: Vault,
        password: String,
    },
    Lock,
    AttachStorage {
        checkpoint: Option<Checkpoint>,
        value: Option<String>,
    },
    #[cfg(feature = "test-boundary")]
    BootstrapBoundary {
        network: String,
        seq: usize,
        leaves: usize,
        root: String,
        history: String,
        frontier: Vec<String>,
    },
    Scan {
        packets: Vec<String>,
    },
    BeginScan,
    FinishScan {
        commit: bool,
    },
    Summary,
    Root {
        seq: usize,
    },
    Checkpoint {
        seq: usize,
    },
    Snapshot {
        checkpoint: Checkpoint,
    },
    RestoreSnapshot {
        checkpoint: Checkpoint,
        value: String,
    },
    Prepare {
        address: String,
        amount: u32,
    },
    Combine,
    Restore {
        value: String,
    },
    Receipt {
        tx: String,
        tag: String,
        amount: u64,
    },
    ExportReceipt {
        tx: String,
    },
    PendingOutcome {
        pending: Pending,
    },
}

fn call(request: Request) -> Result<Value> {
    STATE.with_borrow_mut(|state| match request {
        Request::Create {
            origin,
            network,
            treasury,
            password,
            pin,
        } => {
            let password = Zeroizing::new(password);
            let (vault, wallet) = Wallet::create(origin, network, treasury, &password, &pin)?;
            let address = wallet.address_text();
            *state = Some(wallet);
            Ok(json!({ "vault": vault, "address": address }))
        }
        Request::Open { vault, password } => {
            let password = Zeroizing::new(password);
            let wallet = Wallet::unlock(&vault, &password)?;
            let address = wallet.address_text();
            *state = Some(wallet);
            Ok(json!({ "address": address }))
        }
        Request::Lock => {
            *state = None;
            Ok(Value::Null)
        }
        request => {
            let wallet = state.as_mut().ok_or("Unlock your wallet first.")?;
            match request {
                Request::AttachStorage { checkpoint, value } => wallet
                    .attach_storage(
                        Box::new(crate::paged::Opfs),
                        checkpoint.as_ref(),
                        value.as_deref(),
                    )
                    .map(|restored| json!({"paged": true, "restored": restored})),
                #[cfg(feature = "test-boundary")]
                Request::BootstrapBoundary {
                    network,
                    seq,
                    leaves,
                    root,
                    history,
                    frontier,
                } => wallet
                    .bootstrap_boundary(
                        &network,
                        leaves,
                        &Checkpoint { seq, root, history },
                        &frontier,
                    )
                    .map(|_| Value::Null),
                Request::Scan { packets } => {
                    if packets.len() > 4 {
                        return Err("Ledger packet page is too large.");
                    }
                    for packet in packets {
                        wallet.scan(&wallet::decode(&packet, wire::MAX_TX)?)?;
                    }
                    wallet.summary_checked()
                }
                Request::BeginScan => wallet.begin_scan().map(|_| Value::Null),
                Request::FinishScan { commit } => wallet.finish_scan(commit).map(|_| Value::Null),
                Request::Summary => wallet.summary_checked(),
                Request::Root { seq } => wallet
                    .checkpoint_checked(seq)
                    .map(|p| json!(p.map(|p| p.root))),
                Request::Checkpoint { seq } => wallet.checkpoint_checked(seq).map(|p| json!(p)),
                Request::Snapshot { checkpoint } => {
                    wallet.snapshot(&checkpoint).map(|value| json!(value))
                }
                Request::RestoreSnapshot { checkpoint, value } => wallet
                    .restore_snapshot(&checkpoint, &value)
                    .map(|_| Value::Null),
                Request::Prepare { address, amount } => {
                    wrap(wallet, wallet.prepare(&Address::decode(&address)?, amount)?)
                }
                Request::Combine => wrap(wallet, wallet.combine()?),
                Request::Restore { value } => serde_json::to_value(wallet.restore_pending(&value)?)
                    .map_err(|_| "Cannot restore pending transfer."),
                Request::Receipt { tx, tag, amount } => wallet.verify_receipt(&tx, &tag, amount),
                Request::ExportReceipt { tx } => wallet.export_receipt(&tx),
                Request::PendingOutcome { pending } => wallet.pending_outcome(&pending),
                _ => unreachable!(),
            }
        }
    })
}

fn wrap(wallet: &Wallet, value: Pending) -> Result<Value> {
    Ok(json!({ "sealed": wallet.protect_pending(&value)?, "pending": value }))
}

#[unsafe(no_mangle)]
extern "C" fn swift_alloc(len: usize) -> *mut u8 {
    Box::into_raw(vec![0u8; len].into_boxed_slice()) as *mut u8
}

#[unsafe(no_mangle)]
unsafe extern "C" fn swift_free(ptr: *mut u8, len: usize) {
    drop(unsafe { Box::from_raw(slice::from_raw_parts_mut(ptr, len)) });
}

#[unsafe(no_mangle)]
unsafe extern "C" fn swift_call(ptr: *mut u8, len: usize) -> u64 {
    let input = Zeroizing::new(unsafe { Box::from_raw(slice::from_raw_parts_mut(ptr, len)) });
    let response = match serde_json::from_slice::<Request>(&input) {
        Ok(request) => match call(request) {
            Ok(value) => json!({ "value": value }),
            Err(error) => json!({ "error": error }),
        },
        Err(_) => json!({ "error": "Invalid wallet command." }),
    };
    pack(response)
}

#[unsafe(no_mangle)]
unsafe extern "C" fn swift_scan(ptr: *mut u8, len: usize) -> u64 {
    let bytes = Zeroizing::new(unsafe { Box::from_raw(slice::from_raw_parts_mut(ptr, len)) });
    let result = STATE.with_borrow_mut(|state| {
        let wallet = state.as_mut().ok_or("Unlock your wallet first.")?;
        wallet.scan(&bytes)?;
        Ok::<_, &'static str>(json!({ "seq": wallet.seq() }))
    });
    pack(match result {
        Ok(value) => json!({ "value": value }),
        Err(error) => json!({ "error": error }),
    })
}

fn pack(response: Value) -> u64 {
    let bytes = serde_json::to_vec(&response).unwrap().into_boxed_slice();
    let len = bytes.len();
    let ptr = Box::into_raw(bytes) as *mut u8;
    (u64::from(ptr as u32) << 32) | len as u64
}
