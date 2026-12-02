use std::{
    ffi::{OsStr, c_void},
    fs::{File, OpenOptions},
    io,
    os::windows::{
        ffi::OsStrExt,
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle},
    },
    path::Path,
    ptr::{null, null_mut},
    slice,
};

type Handle = *mut c_void;
const TOKEN_QUERY: u32 = 0x0008;
const TOKEN_USER: i32 = 1;
const WIN_LOCAL_SYSTEM_SID: i32 = 22;
const GENERIC_READ: u32 = 0x8000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;
const CREATE_NEW: u32 = 1;
const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const FILE_TYPE_DISK: u32 = 1;
const OWNER_AND_DACL_SECURITY_INFORMATION: u32 = 0x5;
const SE_FILE_OBJECT: i32 = 1;
const SE_DACL_PROTECTED: u16 = 0x1000;
const FILE_ALL_ACCESS: u32 = 0x001f_01ff;

#[repr(C)]
struct SecurityAttributes {
    length: u32,
    descriptor: *mut c_void,
    inherit_handle: i32,
}

#[repr(C)]
struct SidAndAttributes {
    sid: *mut c_void,
    attributes: u32,
}

#[repr(C)]
struct Acl {
    revision: u8,
    reserved: u8,
    size: u16,
    ace_count: u16,
    reserved2: u16,
}

#[repr(C)]
struct AccessAllowedAce {
    kind: u8,
    flags: u8,
    size: u16,
    mask: u32,
    sid_start: u32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn GetCurrentProcess() -> Handle;
    fn CloseHandle(handle: Handle) -> i32;
    fn LocalFree(memory: *mut c_void) -> *mut c_void;
    fn GetFileType(file: Handle) -> u32;
    fn CreateFileW(
        name: *const u16,
        access: u32,
        share_mode: u32,
        attributes: *const SecurityAttributes,
        disposition: u32,
        flags: u32,
        template: Handle,
    ) -> Handle;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> i32;
    fn GetTokenInformation(
        token: Handle,
        class: i32,
        buffer: *mut c_void,
        length: u32,
        required: *mut u32,
    ) -> i32;
    fn ConvertSidToStringSidW(sid: *mut c_void, text: *mut *mut u16) -> i32;
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string: *const u16,
        revision: u32,
        descriptor: *mut *mut c_void,
        size: *mut u32,
    ) -> i32;
    fn GetSecurityInfo(
        object: Handle,
        kind: i32,
        requested: u32,
        owner: *mut *mut c_void,
        group: *mut *mut c_void,
        dacl: *mut *mut Acl,
        sacl: *mut *mut Acl,
        descriptor: *mut *mut c_void,
    ) -> u32;
    fn GetSecurityDescriptorControl(
        descriptor: *const c_void,
        control: *mut u16,
        revision: *mut u32,
    ) -> i32;
    fn EqualSid(first: *const c_void, second: *const c_void) -> i32;
    fn CreateWellKnownSid(
        kind: i32,
        domain: *const c_void,
        sid: *mut c_void,
        size: *mut u32,
    ) -> i32;
    fn GetAce(acl: *const Acl, index: u32, ace: *mut *mut AccessAllowedAce) -> i32;
}

struct Token(Handle);
impl Drop for Token {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

struct LocalMemory(*mut c_void);
impl Drop for LocalMemory {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0);
        }
    }
}

struct UserSid(Vec<usize>);
impl UserSid {
    fn current() -> io::Result<Self> {
        let mut token = null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = Token(token);
        let mut required = 0;
        unsafe {
            GetTokenInformation(token.0, TOKEN_USER, null_mut(), 0, &mut required);
        }
        if required < size_of::<SidAndAttributes>() as u32 || required > 16_384 {
            return Err(io::Error::last_os_error());
        }
        let mut user = vec![0usize; (required as usize).div_ceil(size_of::<usize>())];
        if unsafe {
            GetTokenInformation(
                token.0,
                TOKEN_USER,
                user.as_mut_ptr().cast(),
                required,
                &mut required,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(user))
    }

    fn pointer(&self) -> *mut c_void {
        // TOKEN_USER stores a pointer into the aligned buffer owned by this struct.
        unsafe { (*self.0.as_ptr().cast::<SidAndAttributes>()).sid }
    }
}

fn wide(value: &OsStr) -> io::Result<Vec<u16>> {
    let mut value: Vec<_> = value.encode_wide().collect();
    if value.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Path contains a NUL.",
        ));
    }
    value.push(0);
    Ok(value)
}

fn convert_user_descriptor(user: &UserSid) -> io::Result<LocalMemory> {
    let mut sid = null_mut();
    if unsafe { ConvertSidToStringSidW(user.pointer(), &mut sid) } == 0 {
        return Err(io::Error::last_os_error());
    }
    let sid_buffer = LocalMemory(sid.cast());
    let mut len = 0;
    while unsafe { *sid.add(len) } != 0 {
        len += 1;
    }
    let sid = String::from_utf16_lossy(unsafe { slice::from_raw_parts(sid, len) });
    drop(sid_buffer);

    // Set the owner and a protected DACL before the filename becomes visible.
    let sddl = format!("O:{sid}D:P(A;;FA;;;{sid})(A;;FA;;;SY)");
    let sddl = wide(OsStr::new(&sddl))?;
    let mut descriptor = null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            1,
            &mut descriptor,
            null_mut(),
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(LocalMemory(descriptor))
}

pub fn create(path: &Path) -> io::Result<File> {
    let name = wide(path.as_os_str())?;
    let user = UserSid::current()?;
    let descriptor = convert_user_descriptor(&user)?;
    let attributes = SecurityAttributes {
        length: size_of::<SecurityAttributes>() as u32,
        descriptor: descriptor.0,
        inherit_handle: 0,
    };
    let handle = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            &attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    if handle as isize == -1 {
        return Err(io::Error::last_os_error());
    }
    let file = unsafe { File::from_raw_handle(handle) };
    verify_private(&file, &user)?;
    Ok(file)
}

pub fn open(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    if file.metadata()?.file_type().is_symlink() {
        return Err(unsafe_permissions());
    }
    verify_private(&file, &UserSid::current()?)?;
    Ok(file)
}

fn unsafe_permissions() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "Treasury seed requires a protected ACL for its Windows owner and SYSTEM.",
    )
}

fn verify_private(file: &File, user: &UserSid) -> io::Result<()> {
    let handle = file.as_raw_handle();
    if unsafe { GetFileType(handle) } != FILE_TYPE_DISK || !file.metadata()?.is_file() {
        return Err(unsafe_permissions());
    }
    let mut owner = null_mut();
    let mut acl = null_mut();
    let mut descriptor = null_mut();
    let status = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_AND_DACL_SECURITY_INFORMATION,
            &mut owner,
            null_mut(),
            &mut acl,
            null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let descriptor = LocalMemory(descriptor);
    let (mut control, mut revision) = (0, 0);
    if owner.is_null()
        || acl.is_null()
        || unsafe { EqualSid(owner, user.pointer()) } == 0
        || unsafe { GetSecurityDescriptorControl(descriptor.0, &mut control, &mut revision) } == 0
        || control & SE_DACL_PROTECTED == 0
        || unsafe { (*acl).ace_count } != 2
    {
        return Err(unsafe_permissions());
    }

    let mut system = [0usize; 16];
    let mut size = size_of_val(&system) as u32;
    if unsafe {
        CreateWellKnownSid(
            WIN_LOCAL_SYSTEM_SID,
            null(),
            system.as_mut_ptr().cast(),
            &mut size,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut user_found = false;
    let mut system_found = false;
    for i in 0..2 {
        let mut ace = null_mut();
        if unsafe { GetAce(acl, i, &mut ace) } == 0 || ace.is_null() {
            return Err(unsafe_permissions());
        }
        let ace = unsafe { &*ace };
        if ace.kind != 0 || ace.flags != 0 || ace.mask & FILE_ALL_ACCESS != FILE_ALL_ACCESS {
            return Err(unsafe_permissions());
        }
        let sid = (&raw const ace.sid_start).cast();
        user_found |= unsafe { EqualSid(sid, user.pointer()) } != 0;
        system_found |= unsafe { EqualSid(sid, system.as_ptr().cast()) } != 0;
    }
    if !user_found || !system_found {
        return Err(unsafe_permissions());
    }
    Ok(())
}
