use aes_gcm_siv::{
    Aes256GcmSiv, Nonce, Tag,
    aead::{AeadInPlace, KeyInit},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::{Result, entropy};

const PAGE_SIZE: usize = 4096;
const PAGE_BODY: usize = PAGE_SIZE - 30;
const FREE_SIZE: usize = 76;
const MAX_KEY: usize = 64;
const MAX_VALUE: usize = 256;
const MAX_HEIGHT: usize = 16;
const INVALID: &str = "Wallet storage failed authentication.";
const IO_ERROR: &str = "Local wallet storage is unavailable or full.";

pub(crate) trait Files {
    fn read(&self, file: i32, offset: u64, bytes: &mut [u8]) -> Result<()>;
    fn write(&self, file: i32, offset: u64, bytes: &[u8]) -> Result<()>;
    fn size(&self, file: i32) -> Result<u64>;
    fn truncate(&self, file: i32, size: u64) -> Result<()>;
    fn flush(&self, file: i32) -> Result<()>;
}

#[cfg(target_arch = "wasm32")]
pub(crate) struct Opfs;

#[cfg(target_arch = "wasm32")]
impl Files for Opfs {
    fn read(&self, file: i32, offset: u64, bytes: &mut [u8]) -> Result<()> {
        #[link(wasm_import_module = "swift")]
        unsafe extern "C" {
            fn storage_read(file: i32, offset: u64, ptr: *mut u8, len: usize) -> i32;
        }
        (unsafe { storage_read(file, offset, bytes.as_mut_ptr(), bytes.len()) }
            == bytes.len() as i32)
            .then_some(())
            .ok_or(IO_ERROR)
    }

    fn write(&self, file: i32, offset: u64, bytes: &[u8]) -> Result<()> {
        #[link(wasm_import_module = "swift")]
        unsafe extern "C" {
            fn storage_write(file: i32, offset: u64, ptr: *const u8, len: usize) -> i32;
        }
        (unsafe { storage_write(file, offset, bytes.as_ptr(), bytes.len()) } == bytes.len() as i32)
            .then_some(())
            .ok_or(IO_ERROR)
    }

    fn size(&self, file: i32) -> Result<u64> {
        #[link(wasm_import_module = "swift")]
        unsafe extern "C" {
            fn storage_size(file: i32) -> i64;
        }
        u64::try_from(unsafe { storage_size(file) }).map_err(|_| IO_ERROR)
    }

    fn truncate(&self, file: i32, size: u64) -> Result<()> {
        #[link(wasm_import_module = "swift")]
        unsafe extern "C" {
            fn storage_truncate(file: i32, size: u64) -> i32;
        }
        (unsafe { storage_truncate(file, size) } == 1)
            .then_some(())
            .ok_or(IO_ERROR)
    }

    fn flush(&self, file: i32) -> Result<()> {
        #[link(wasm_import_module = "swift")]
        unsafe extern "C" {
            fn storage_flush(file: i32) -> i32;
        }
        (unsafe { storage_flush(file) } == 1)
            .then_some(())
            .ok_or(IO_ERROR)
    }
}

#[derive(Clone, Copy, Deserialize, Serialize)]
struct PageRef {
    slot: u64,
    epoch: [u8; 16],
    hash: [u8; 32],
}

#[derive(Default, Deserialize, Serialize)]
struct Page {
    items: Vec<(Vec<u8>, Vec<u8>)>,
    children: Vec<PageRef>,
}

impl Page {
    fn weight(&self) -> usize {
        self.items
            .iter()
            .map(|(k, v)| k.len() + v.len() + 4)
            .sum::<usize>()
            + self.children.len() * 58
            + 8
    }

    fn valid(&self) -> bool {
        !self.items.is_empty()
            && self.weight() <= PAGE_BODY
            && self
                .items
                .iter()
                .all(|(k, v)| !k.is_empty() && k.len() <= MAX_KEY && v.len() <= MAX_VALUE)
            && self.items.windows(2).all(|r| r[0].0 < r[1].0)
            && (self.children.is_empty() || self.children.len() == self.items.len() + 1)
    }
}

#[derive(Clone, Copy, Deserialize, Serialize)]
struct FreeRef {
    record: u64,
    hash: [u8; 32],
}

#[derive(Clone, Copy, Default, Deserialize, Serialize)]
pub(crate) struct Root {
    tree: Option<PageRef>,
    slots: u64,
    free: Option<FreeRef>,
    records: u64,
}

struct Stage {
    start: Root,
    epoch: [u8; 16],
    recyclable: Vec<u64>,
    retired: Sha256,
    sealed: bool,
    flushed: bool,
    dirty: bool,
}

pub(crate) struct Store {
    files: Box<dyn Files>,
    cipher: Aes256GcmSiv,
    root: Root,
    stage: Option<Stage>,
}

enum Insert {
    Node(PageRef),
    Split(PageRef, (Vec<u8>, Vec<u8>), PageRef),
}

impl Store {
    pub(crate) fn open(files: Box<dyn Files>, key: &[u8; 32], root: Root) -> Result<Self> {
        let mut store = Self {
            files,
            cipher: Aes256GcmSiv::new_from_slice(key).unwrap(),
            root: Root::default(),
            stage: None,
        };
        store.load(root)?;
        Ok(store)
    }

    pub(crate) fn load(&mut self, root: Root) -> Result<()> {
        if root.slots.checked_mul(PAGE_SIZE as u64).ok_or(INVALID)? > self.files.size(0)?
            || root.records.checked_mul(FREE_SIZE as u64).ok_or(INVALID)? > self.files.size(1)?
        {
            return Err(INVALID);
        }
        self.root = root;
        if let Some(reference) = root.tree {
            if let Err(error) = self.read_page(reference) {
                self.root = Root::default();
                return Err(error);
            }
        }
        Ok(())
    }

    pub(crate) fn clear(&self) -> Result<()> {
        self.files.truncate(0, 0)?;
        self.files.truncate(1, 0)
    }

    pub(crate) fn begin(&mut self) -> Result<()> {
        if self.stage.is_some() {
            return Err("A ledger scan is already in progress.");
        }
        self.stage = Some(Stage {
            start: self.root,
            epoch: entropy()?,
            recyclable: Vec::new(),
            retired: Sha256::new(),
            sealed: false,
            flushed: false,
            dirty: false,
        });
        Ok(())
    }

    pub(crate) fn snapshot(&mut self) -> Result<Root> {
        if self.stage.as_ref().is_some_and(|stage| !stage.sealed) {
            let ready = std::mem::take(&mut self.stage.as_mut().unwrap().recyclable);
            for slot in ready {
                self.queue_free_slot(slot)?;
            }
            let stage = self.stage.as_ref().unwrap();
            let mut seen = Sha256::new();
            let mut free = self.root.free;
            for index in stage.start.records..self.root.records {
                let (slot, _) = self.read_free(index, None)?;
                seen.update(slot.to_le_bytes());
                free = Some(self.write_free(index, slot, free, 2)?);
            }
            if seen.finalize() != stage.retired.clone().finalize() {
                return Err(INVALID);
            }
            self.root.free = free;
            self.stage.as_mut().unwrap().sealed = true;
        }
        self.files.flush(0)?;
        self.files.flush(1)?;
        if let Some(stage) = &mut self.stage {
            stage.flushed = true;
        }
        Ok(self.root)
    }

    pub(crate) fn finish(&mut self, commit: bool) -> Result<()> {
        if commit
            && self
                .stage
                .as_ref()
                .is_some_and(|stage| stage.dirty && !stage.flushed)
        {
            return Err("Flush the wallet checkpoint before committing.");
        }
        let stage = self.stage.take().ok_or("No ledger scan is in progress.")?;
        if !commit {
            self.root = stage.start;
        }
        Ok(())
    }

    fn key_aad(domain: u8, index: u64) -> [u8; 9] {
        let mut aad = [domain; 9];
        aad[1..].copy_from_slice(&index.to_le_bytes());
        aad
    }

    fn write_free(
        &self,
        index: u64,
        slot: u64,
        next: Option<FreeRef>,
        domain: u8,
    ) -> Result<FreeRef> {
        let nonce = entropy::<12>()?;
        let mut record = [0; FREE_SIZE];
        record[..12].copy_from_slice(&nonce);
        record[12..20].copy_from_slice(&slot.to_le_bytes());
        if let Some(next) = next {
            record[20..28].copy_from_slice(&next.record.to_le_bytes());
            record[28..60].copy_from_slice(&next.hash);
        } else {
            record[20..28].copy_from_slice(&u64::MAX.to_le_bytes());
        }
        let tag = self
            .cipher
            .encrypt_in_place_detached(
                &Nonce::from(nonce),
                &Self::key_aad(domain, index),
                &mut record[12..60],
            )
            .map_err(|_| INVALID)?;
        record[60..].copy_from_slice(&tag);
        self.files.write(
            1,
            index.checked_mul(FREE_SIZE as u64).ok_or(IO_ERROR)?,
            &record,
        )?;
        Ok(FreeRef {
            record: index,
            hash: Sha256::digest(record).into(),
        })
    }

    fn read_free(&self, index: u64, expected: Option<[u8; 32]>) -> Result<(u64, Option<FreeRef>)> {
        if index >= self.root.records {
            return Err(INVALID);
        }
        let mut record = [0; FREE_SIZE];
        self.files.read(
            1,
            index.checked_mul(FREE_SIZE as u64).ok_or(INVALID)?,
            &mut record,
        )?;
        if expected.is_some_and(|hash| hash != <[u8; 32]>::from(Sha256::digest(record))) {
            return Err(INVALID);
        }
        let domain = if expected.is_some() { 2 } else { 1 };
        let (nonce, body) = record.split_at_mut(12);
        let (data, tag) = body.split_at_mut(48);
        self.cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(nonce),
                &Self::key_aad(domain, index),
                data,
                Tag::from_slice(tag),
            )
            .map_err(|_| INVALID)?;
        let slot = u64::from_le_bytes(data[..8].try_into().unwrap());
        let next = u64::from_le_bytes(data[8..16].try_into().unwrap());
        if slot >= self.root.slots || (next != u64::MAX && next >= index) {
            return Err(INVALID);
        }
        Ok((
            slot,
            (next != u64::MAX).then(|| FreeRef {
                record: next,
                hash: data[16..].try_into().unwrap(),
            }),
        ))
    }

    fn queue_free_slot(&mut self, slot: u64) -> Result<()> {
        let index = self.root.records;
        self.write_free(index, slot, None, 1)?;
        self.stage
            .as_mut()
            .unwrap()
            .retired
            .update(slot.to_le_bytes());
        self.root.records = index.checked_add(1).ok_or(IO_ERROR)?;
        Ok(())
    }

    fn allocate(&mut self) -> Result<u64> {
        let stage = self
            .stage
            .as_mut()
            .ok_or("No ledger scan is in progress.")?;
        if stage.sealed {
            return Err("The current wallet checkpoint is already flushed.");
        }
        if let Some(slot) = stage.recyclable.pop() {
            return Ok(slot);
        }
        if let Some(free) = self.root.free {
            let (slot, next) = self.read_free(free.record, Some(free.hash))?;
            self.root.free = next;
            return Ok(slot);
        }
        let slot = self.root.slots;
        self.root.slots = slot.checked_add(1).ok_or(IO_ERROR)?;
        Ok(slot)
    }

    fn retire(&mut self, page: PageRef) -> Result<()> {
        let stage = self
            .stage
            .as_mut()
            .ok_or("No ledger scan is in progress.")?;
        if page.epoch == stage.epoch {
            stage.recyclable.push(page.slot);
            Ok(())
        } else {
            self.queue_free_slot(page.slot)
        }
    }

    fn read_page(&self, reference: PageRef) -> Result<Page> {
        if reference.slot >= self.root.slots {
            return Err(INVALID);
        }
        let mut bytes = Zeroizing::new([0; PAGE_SIZE]);
        self.files.read(
            0,
            reference
                .slot
                .checked_mul(PAGE_SIZE as u64)
                .ok_or(INVALID)?,
            bytes.as_mut(),
        )?;
        if <[u8; 32]>::from(Sha256::digest(bytes.as_ref())) != reference.hash {
            return Err(INVALID);
        }
        let (nonce, rest) = bytes.split_at_mut(12);
        let (payload, tag) = rest.split_at_mut(PAGE_SIZE - 28);
        self.cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(nonce),
                &Self::key_aad(0, reference.slot),
                payload,
                Tag::from_slice(tag),
            )
            .map_err(|_| INVALID)?;
        let len = usize::from(u16::from_le_bytes(payload[..2].try_into().unwrap()));
        let page: Page =
            postcard::from_bytes(payload.get(2..2 + len).ok_or(INVALID)?).map_err(|_| INVALID)?;
        page.valid().then_some(page).ok_or(INVALID)
    }

    fn write_page(&mut self, page: &Page) -> Result<PageRef> {
        let slot = self.allocate()?;
        let nonce = entropy::<12>()?;
        let mut bytes = Zeroizing::new([0; PAGE_SIZE]);
        bytes[..12].copy_from_slice(&nonce);
        let (payload, tag) = bytes[12..].split_at_mut(PAGE_SIZE - 28);
        let len = postcard::to_slice(page, &mut payload[2..])
            .map_err(|_| IO_ERROR)?
            .len() as u16;
        payload[..2].copy_from_slice(&len.to_le_bytes());
        let tag_value = self
            .cipher
            .encrypt_in_place_detached(&Nonce::from(nonce), &Self::key_aad(0, slot), payload)
            .map_err(|_| INVALID)?;
        tag.copy_from_slice(&tag_value);
        self.files.write(
            0,
            slot.checked_mul(PAGE_SIZE as u64).ok_or(IO_ERROR)?,
            bytes.as_ref(),
        )?;
        Ok(PageRef {
            slot,
            epoch: self.stage.as_ref().unwrap().epoch,
            hash: Sha256::digest(bytes.as_ref()).into(),
        })
    }

    pub(crate) fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        let mut next = self.root.tree;
        for _ in 0..MAX_HEIGHT {
            let Some(reference) = next else {
                return Ok(None);
            };
            let mut page = self.read_page(reference)?;
            match page.items.binary_search_by(|(k, _)| k.as_slice().cmp(key)) {
                Ok(i) => {
                    let value = std::mem::take(&mut page.items[i].1);
                    return Ok((!value.is_empty()).then_some(value));
                }
                Err(i) => next = page.children.get(i).copied(),
            }
        }
        Err(INVALID)
    }

    pub(crate) fn seek(&self, key: &[u8], upward: bool) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let mut bound = key.to_vec();
        loop {
            let mut candidate = None;
            let mut next = self.root.tree;
            for _ in 0..MAX_HEIGHT {
                let Some(reference) = next else { break };
                let mut page = self.read_page(reference)?;
                let child = page
                    .items
                    .partition_point(|(k, _)| if upward { k <= &bound } else { k < &bound });
                next = page.children.get(child).copied();
                let index = if upward {
                    Some(child)
                } else {
                    child.checked_sub(1)
                };
                if let Some(index) = index.filter(|i| *i < page.items.len()) {
                    candidate = Some(page.items.swap_remove(index));
                }
            }
            if next.is_some() {
                return Err(INVALID);
            }
            match candidate {
                Some((key, value)) if value.is_empty() => bound = key,
                candidate => return Ok(candidate),
            }
        }
    }

    pub(crate) fn put(&mut self, key: Vec<u8>, value: Vec<u8>) -> Result<()> {
        if key.is_empty() || key.len() > MAX_KEY || value.len() > MAX_VALUE {
            return Err("Invalid wallet storage record.");
        }
        let stage = self
            .stage
            .as_mut()
            .ok_or("No ledger scan is in progress.")?;
        if stage.sealed {
            return Err("The current wallet checkpoint is already flushed.");
        }
        stage.dirty = true;
        let node = self.insert(self.root.tree, (key, value), 0)?;
        self.root.tree = Some(match node {
            Insert::Node(node) => node,
            Insert::Split(left, mid, right) => self.write_page(&Page {
                items: vec![mid],
                children: vec![left, right],
            })?,
        });
        Ok(())
    }

    fn insert(
        &mut self,
        reference: Option<PageRef>,
        item: (Vec<u8>, Vec<u8>),
        height: usize,
    ) -> Result<Insert> {
        if height == MAX_HEIGHT {
            return Err(INVALID);
        }
        let mut page = if let Some(reference) = reference {
            self.read_page(reference)?
        } else {
            Page::default()
        };
        match page.items.binary_search_by(|(k, _)| k.cmp(&item.0)) {
            Ok(i) => page.items[i] = item,
            Err(i) if page.children.is_empty() => page.items.insert(i, item),
            Err(i) => match self.insert(Some(page.children[i]), item, height + 1)? {
                Insert::Node(child) => page.children[i] = child,
                Insert::Split(left, mid, right) => {
                    page.children[i] = left;
                    page.children.insert(i + 1, right);
                    page.items.insert(i, mid);
                }
            },
        }
        let result = if page.weight() <= PAGE_BODY {
            Insert::Node(self.write_page(&page)?)
        } else {
            let half = page.weight() / 2;
            let child_weight = usize::from(!page.children.is_empty()) * 58;
            let mut weight = 0;
            let mid = page
                .items
                .iter()
                .position(|(k, v)| {
                    weight += k.len() + v.len() + 4 + child_weight;
                    weight >= half
                })
                .ok_or(INVALID)?;
            let right_items = page.items.split_off(mid + 1);
            let middle = page.items.pop().ok_or(INVALID)?;
            let right_children = if page.children.is_empty() {
                vec![]
            } else {
                page.children.split_off(mid + 1)
            };
            let right = Page {
                items: right_items,
                children: right_children,
            };
            Insert::Split(self.write_page(&page)?, middle, self.write_page(&right)?)
        };
        if let Some(old) = reference {
            self.retire(old)?;
        }
        Ok(result)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::{cell::RefCell, rc::Rc};

    use super::*;

    #[derive(Clone, Default)]
    pub(crate) struct MemoryFiles(Rc<RefCell<[Vec<u8>; 2]>>);

    impl Files for MemoryFiles {
        fn read(&self, file: i32, offset: u64, bytes: &mut [u8]) -> Result<()> {
            let offset = offset as usize;
            let files = self.0.borrow();
            bytes.copy_from_slice(
                files[file as usize]
                    .get(offset..offset + bytes.len())
                    .ok_or(IO_ERROR)?,
            );
            Ok(())
        }
        fn write(&self, file: i32, offset: u64, bytes: &[u8]) -> Result<()> {
            let offset = offset as usize;
            let mut files = self.0.borrow_mut();
            let file = &mut files[file as usize];
            if file.len() < offset + bytes.len() {
                file.resize(offset + bytes.len(), 0);
            }
            file[offset..offset + bytes.len()].copy_from_slice(bytes);
            Ok(())
        }
        fn size(&self, file: i32) -> Result<u64> {
            Ok(self.0.borrow()[file as usize].len() as u64)
        }
        fn truncate(&self, file: i32, size: u64) -> Result<()> {
            self.0.borrow_mut()[file as usize].truncate(size as usize);
            Ok(())
        }
        fn flush(&self, _: i32) -> Result<()> {
            Ok(())
        }
    }

    #[test]
    fn copy_on_write_pages_and_reuse_survive_rollback_and_reopen() {
        let files = MemoryFiles::default();
        let mut store = Store::open(Box::new(files.clone()), &[7; 32], Root::default()).unwrap();
        store.begin().unwrap();
        for i in (0u16..1000).rev() {
            store
                .put(i.to_be_bytes().to_vec(), vec![(i % 251) as u8; 160])
                .unwrap();
        }
        let first = store.snapshot().unwrap();
        store.finish(true).unwrap();
        for i in 0u16..1000 {
            assert_eq!(
                store.get(&i.to_be_bytes()).unwrap(),
                Some(vec![(i % 251) as u8; 160])
            );
        }
        assert_eq!(
            store.seek(&500u16.to_be_bytes(), true).unwrap().unwrap().0,
            501u16.to_be_bytes()
        );
        assert_eq!(
            store.seek(&500u16.to_be_bytes(), false).unwrap().unwrap().0,
            499u16.to_be_bytes()
        );

        store.begin().unwrap();
        store.put(500u16.to_be_bytes().to_vec(), vec![]).unwrap();
        assert!(store.get(&500u16.to_be_bytes()).unwrap().is_none());
        store.snapshot().unwrap();
        store.finish(false).unwrap();
        assert!(store.get(&500u16.to_be_bytes()).unwrap().is_some());

        let mut restored = Store::open(Box::new(files.clone()), &[7; 32], first).unwrap();
        restored.begin().unwrap();
        restored.finish(true).unwrap();
        restored.begin().unwrap();
        restored
            .put(500u16.to_be_bytes().to_vec(), vec![1])
            .unwrap();
        assert!(restored.finish(true).is_err());
        restored.finish(false).unwrap();
        for i in 0..20 {
            restored.begin().unwrap();
            restored
                .put(500u16.to_be_bytes().to_vec(), vec![i + 1])
                .unwrap();
            restored.snapshot().unwrap();
            restored.finish(true).unwrap();
        }
        assert!(restored.root.slots <= first.slots + 6);
        assert_eq!(restored.get(&500u16.to_be_bytes()).unwrap(), Some(vec![20]));
    }

    #[test]
    fn corrupt_persisted_page_cannot_be_read() {
        let files = MemoryFiles::default();
        let mut store = Store::open(Box::new(files.clone()), &[9; 32], Root::default()).unwrap();
        store.begin().unwrap();
        store.put(vec![1], vec![21]).unwrap();
        let root = store.snapshot().unwrap();
        store.finish(true).unwrap();
        let slot = root.tree.unwrap().slot as usize;
        files.0.borrow_mut()[0][slot * PAGE_SIZE + 100] ^= 1;
        assert!(matches!(store.get(&[1]), Err(INVALID)));
        assert!(matches!(
            Store::open(Box::new(files), &[9; 32], root),
            Err(INVALID)
        ));
    }
}
