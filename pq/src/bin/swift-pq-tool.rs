use std::{
    env,
    fs::OpenOptions,
    io::{self, Read, Write},
    path::Path,
};

use ml_dsa::{Keypair, MlDsa87, SigningKey};
use sha2::{Digest, Sha256};
use swift_pq::{
    entropy, migration,
    wire::{self, Address},
};
use zeroize::Zeroizing;

#[cfg(unix)]
use std::fs::File;

#[cfg(windows)]
#[path = "swift-pq-tool/windows_acl.rs"]
mod windows_acl;

#[cfg(windows)]
use windows_acl::{create as create_private, open as open_private};

#[cfg(unix)]
fn create_private(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(unix)]
fn open_private(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::PermissionsExt;
    let file = File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Treasury seed requires a private regular file.",
        ));
    }
    Ok(file)
}

fn create(path: &str, bytes: &[u8]) -> std::io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(Path::new(path))?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn read_seed(path: &str) -> io::Result<Zeroizing<[u8; wire::ID_LEN]>> {
    let file = open_private(Path::new(path))?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(wire::ID_LEN + 1));
    file.take((wire::ID_LEN + 1) as u64)
        .read_to_end(&mut bytes)?;
    let seed = bytes.as_slice().try_into().map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "Treasury seed must be 32 bytes.",
        )
    })?;
    Ok(Zeroizing::new(seed))
}

fn write_private(path: &str, bytes: &[u8]) -> io::Result<()> {
    let mut file = create_private(Path::new(path))?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = env::args().skip(1).collect::<Vec<_>>();
    match args
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        ["treasury", secret_path, public_path] => {
            let seed = Zeroizing::new(entropy::<32>()?);
            let signing = SigningKey::<MlDsa87>::from_seed(&ml_dsa::Seed::from(*seed));
            write_private(secret_path, seed.as_ref())?;
            write_private(public_path, signing.verifying_key().encode().as_slice())?;
        }
        ["public", secret_path, public_path] => {
            let seed = read_seed(secret_path)?;
            let signing = SigningKey::<MlDsa87>::from_seed(&ml_dsa::Seed::from(*seed));
            write_private(public_path, signing.verifying_key().encode().as_slice())?;
        }
        ["mint", secret_path, address, amount, output] => {
            let seed = read_seed(secret_path)?;
            let packet = wire::mint(*seed, &Address::decode(address)?, amount.parse()?)?;
            create(output, &packet)?;
        }
        [
            "approve-migration",
            secret_path,
            manifest_path,
            trusted_sha256,
            output,
        ] => {
            let mut manifest = Vec::with_capacity(migration::MANIFEST_LEN + 1);
            std::fs::File::open(manifest_path)?
                .take((migration::MANIFEST_LEN + 1) as u64)
                .read_to_end(&mut manifest)?;
            if hex::encode(Sha256::digest(&manifest)) != *trusted_sha256 {
                return Err("The migration manifest does not match the independently trusted SHA-256 digest.".into());
            }
            let seed = read_seed(secret_path)?;
            create(output, &migration::approve(*seed, &manifest)?)?;
        }
        _ => {
            return Err(
                "Usage: swift-pq-tool treasury SECRET PUBLIC | public SECRET PUBLIC | mint SECRET ADDRESS AMOUNT PACKET | approve-migration SECRET MANIFEST TRUSTED_SHA256 APPROVAL"
                    .into(),
            );
        }
    }
    Ok(())
}
