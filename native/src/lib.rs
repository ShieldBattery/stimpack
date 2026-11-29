use std::cell::RefCell;
use std::ffi::OsStr;
use std::io;
use std::mem::{self, offset_of};
use std::os::windows::ffi::OsStrExt;
use std::ptr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};

use anyhow::{Context as AnyhowContext, Result, anyhow};
use neon::context::Context;
use neon::prelude::*;
use shellcode::build_injected_code;
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::NtCreateSection;
use windows_sys::Wdk::System::Memory::{NtMapViewOfSection, NtUnmapViewOfSection, ViewUnmap};
use windows_sys::Win32::Foundation::{CloseHandle, FALSE, HANDLE, WAIT_OBJECT_0};
use windows_sys::Win32::System::Diagnostics::Debug::{
    IMAGE_DATA_DIRECTORY, IMAGE_DIRECTORY_ENTRY_EXPORT, IMAGE_DIRECTORY_ENTRY_TLS, IMAGE_FILE_DLL,
    IMAGE_FILE_HEADER, IMAGE_NT_HEADERS32, IMAGE_NT_HEADERS64, ReadProcessMemory,
    WriteProcessMemory,
};
use windows_sys::Win32::System::Kernel::MAXULONG;
use windows_sys::Win32::System::Memory::{
    MEM_FREE, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY,
    PAGE_READWRITE, SEC_COMMIT, SEC_IMAGE, SECTION_MAP_EXECUTE, SECTION_MAP_READ,
    SECTION_MAP_WRITE, SECTION_QUERY, VirtualProtectEx, VirtualQueryEx,
};
use windows_sys::Win32::System::SystemInformation::{
    GetNativeSystemInfo, IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_I386, SYSTEM_INFO,
};
use windows_sys::Win32::System::SystemServices::{
    IMAGE_DOS_HEADER, IMAGE_DOS_SIGNATURE, IMAGE_EXPORT_DIRECTORY, IMAGE_NT_SIGNATURE,
    IMAGE_TLS_DIRECTORY32, IMAGE_TLS_DIRECTORY64,
};
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, CreateProcessW, GetCurrentProcess, GetExitCodeProcess, INFINITE,
    PROCESS_INFORMATION, ResumeThread, STARTUPINFOW, TerminateProcess, WaitForSingleObject,
};

mod shellcode;

// These types are read directly from PE files in another process. Some windows-sys
// definitions have lower Rust alignment than their winapi counterparts, but the
// on-disk sizes and offsets must stay the same for both PE32 and PE32+.
const _: () = {
    assert!(mem::size_of::<IMAGE_DOS_HEADER>() == 64);
    assert!(offset_of!(IMAGE_DOS_HEADER, e_lfanew) == 60);
    assert!(mem::size_of::<IMAGE_FILE_HEADER>() == 20);
    assert!(mem::size_of::<IMAGE_DATA_DIRECTORY>() == 8);
    assert!(mem::size_of::<IMAGE_EXPORT_DIRECTORY>() == 40);
    assert!(offset_of!(IMAGE_EXPORT_DIRECTORY, Name) == 12);
    assert!(mem::size_of::<IMAGE_NT_HEADERS32>() == 248);
    assert!(mem::size_of::<IMAGE_NT_HEADERS64>() == 264);
    assert!(offset_of!(IMAGE_NT_HEADERS32, FileHeader) == 4);
    assert!(offset_of!(IMAGE_NT_HEADERS64, FileHeader) == 4);
    assert!(offset_of!(IMAGE_NT_HEADERS32, OptionalHeader) == 24);
    assert!(offset_of!(IMAGE_NT_HEADERS64, OptionalHeader) == 24);
    assert!(offset_of!(IMAGE_NT_HEADERS32, OptionalHeader.ImageBase) == 52);
    assert!(offset_of!(IMAGE_NT_HEADERS64, OptionalHeader.ImageBase) == 48);
    assert!(offset_of!(IMAGE_NT_HEADERS32, OptionalHeader.NumberOfRvaAndSizes) == 116);
    assert!(offset_of!(IMAGE_NT_HEADERS64, OptionalHeader.NumberOfRvaAndSizes) == 132);
    assert!(offset_of!(IMAGE_NT_HEADERS32, OptionalHeader.DataDirectory) == 120);
    assert!(offset_of!(IMAGE_NT_HEADERS64, OptionalHeader.DataDirectory) == 136);
    assert!(mem::size_of::<IMAGE_TLS_DIRECTORY32>() == 24);
    assert!(mem::size_of::<IMAGE_TLS_DIRECTORY64>() == 40);
    assert!(offset_of!(IMAGE_TLS_DIRECTORY32, AddressOfCallBacks) == 12);
    assert!(offset_of!(IMAGE_TLS_DIRECTORY64, AddressOfCallBacks) == 24);
};

macro_rules! log {
    ($($args:tt)*) => {{
        LOG_CALLBACK.with(|cb| {
            let cb = cb.borrow();
            if let Some(ref cb) = *cb {
                cb.log(format!($($args)*));
            }
        });
    }};
}

thread_local!(static LOG_CALLBACK: RefCell<Option<LogCallback>> = const { RefCell::new(None) });

struct LogCallback {
    channel: Channel,
    // With N-API 6+, Neon queues the root for release when the last Arc drops.
    callback: Arc<Root<JsFunction>>,
}

impl LogCallback {
    fn new(channel: Channel, callback: Root<JsFunction>) -> LogCallback {
        LogCallback {
            channel,
            callback: Arc::new(callback),
        }
    }

    fn log(&self, msg: String) {
        let cb = Arc::clone(&self.callback);
        let _ = self.channel.try_send(move |mut cx| {
            let cb = cb.to_inner(&mut cx);
            cb.call_with(&cx).arg(cx.string(&msg)).exec(&mut cx)?;
            Ok(())
        });
    }
}

/// The parts of `SYSTEM_INFO` we use, as plain values so they can be stored in a `static`
/// (`SYSTEM_INFO` itself contains raw pointers, so it isn't `Sync`).
struct SystemInfo {
    page_size: usize,
    allocation_granularity: usize,
    max_application_address: usize,
}

fn system_info() -> &'static SystemInfo {
    static INFO: OnceLock<SystemInfo> = OnceLock::new();

    INFO.get_or_init(|| {
        let mut info = mem::MaybeUninit::<SYSTEM_INFO>::uninit();
        // SAFETY: GetNativeSystemInfo cannot fail and always fills in the whole struct.
        let info = unsafe {
            GetNativeSystemInfo(info.as_mut_ptr());
            info.assume_init()
        };

        SystemInfo {
            page_size: info.dwPageSize as usize,
            allocation_granularity: info.dwAllocationGranularity as usize,
            max_application_address: info.lpMaximumApplicationAddress as usize,
        }
    })
}

fn page_size() -> usize {
    system_info().page_size
}

fn allocation_granularity() -> usize {
    system_info().allocation_granularity
}

fn round_to_pages(s: usize) -> usize {
    s.saturating_add(page_size() - 1) & !(page_size() - 1)
}

fn align_down_by(s: usize, alignment: usize) -> usize {
    s & !(alignment - 1)
}

fn align_up_by(s: usize, alignment: usize) -> usize {
    align_down_by(s.saturating_add(alignment - 1), alignment)
}

pub trait PeTLS {
    fn addr_of_callbacks(&self) -> usize;
}

impl PeTLS for IMAGE_TLS_DIRECTORY64 {
    fn addr_of_callbacks(&self) -> usize {
        self.AddressOfCallBacks as usize
    }
}

impl PeTLS for IMAGE_TLS_DIRECTORY32 {
    fn addr_of_callbacks(&self) -> usize {
        self.AddressOfCallBacks as usize
    }
}

pub trait PeImage {
    fn imagebase(&self) -> usize;
    fn is_dll(&self) -> bool;
    fn valid_signature(&self) -> bool;
    fn machine(&self) -> u16;
    fn is64bit(&self) -> bool {
        self.machine() == IMAGE_FILE_MACHINE_AMD64
    }
    fn data_dir(&self, index: u16) -> IMAGE_DATA_DIRECTORY;
    fn export_dir(&self) -> IMAGE_DATA_DIRECTORY {
        self.data_dir(IMAGE_DIRECTORY_ENTRY_EXPORT)
    }
    fn export_dd(&self) -> Option<IMAGE_DATA_DIRECTORY> {
        let export_dd = self.export_dir();
        if export_dd.Size == 0
            || export_dd.VirtualAddress == 0
            || (export_dd.Size as usize) < mem::size_of::<IMAGE_EXPORT_DIRECTORY>()
        {
            return None;
        }
        Some(export_dd)
    }
    fn tls_dir(&self) -> IMAGE_DATA_DIRECTORY {
        self.data_dir(IMAGE_DIRECTORY_ENTRY_TLS)
    }
    fn tls_dd(&self) -> Option<IMAGE_DATA_DIRECTORY> {
        let tls_dd = self.tls_dir();
        if tls_dd.Size == 0 || tls_dd.VirtualAddress == 0 {
            return None;
        }

        match self.is64bit() {
            true if tls_dd.Size as usize == mem::size_of::<IMAGE_TLS_DIRECTORY64>() => Some(tls_dd),
            false if tls_dd.Size as usize == mem::size_of::<IMAGE_TLS_DIRECTORY32>() => {
                Some(tls_dd)
            }
            _ => None,
        }
    }
}

impl PeImage for IMAGE_NT_HEADERS32 {
    fn imagebase(&self) -> usize {
        self.OptionalHeader.ImageBase as usize
    }
    fn data_dir(&self, index: u16) -> IMAGE_DATA_DIRECTORY {
        if self.OptionalHeader.NumberOfRvaAndSizes <= index.into() {
            return IMAGE_DATA_DIRECTORY {
                VirtualAddress: 0,
                Size: 0,
            };
        }
        self.OptionalHeader.DataDirectory[index as usize]
    }
    fn is_dll(&self) -> bool {
        self.FileHeader.Characteristics & IMAGE_FILE_DLL != 0
    }
    fn valid_signature(&self) -> bool {
        self.Signature == IMAGE_NT_SIGNATURE
    }
    fn machine(&self) -> u16 {
        self.FileHeader.Machine
    }
}

impl PeImage for IMAGE_NT_HEADERS64 {
    fn imagebase(&self) -> usize {
        self.OptionalHeader.ImageBase as usize
    }
    fn data_dir(&self, index: u16) -> IMAGE_DATA_DIRECTORY {
        if self.OptionalHeader.NumberOfRvaAndSizes <= index.into() {
            return IMAGE_DATA_DIRECTORY {
                VirtualAddress: 0,
                Size: 0,
            };
        }
        self.OptionalHeader.DataDirectory[index as usize]
    }
    fn is_dll(&self) -> bool {
        self.FileHeader.Characteristics & IMAGE_FILE_DLL != 0
    }
    fn valid_signature(&self) -> bool {
        self.Signature == IMAGE_NT_SIGNATURE
    }
    fn machine(&self) -> u16 {
        self.FileHeader.Machine
    }
}

pub struct DynamicCodeSection {
    h: HANDLE,
    data_size: usize,
    view_size: usize,
}

impl DynamicCodeSection {
    pub fn new(data: &[u8]) -> Result<Self> {
        if data.len() > MAXULONG as usize {
            return Err(anyhow!("Unsupported section size {}", data.len()));
        }

        let mut sect = Self {
            h: ptr::null_mut(),
            data_size: data.len(),
            view_size: 0,
        };

        unsafe {
            // Set the unnamed object attributes
            let mut obj_attr = OBJECT_ATTRIBUTES {
                Length: mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
                ..mem::zeroed()
            };

            // Create the section object
            let section_max_size = round_to_pages(data.len()) as i64;
            let status = NtCreateSection(
                ptr::addr_of_mut!(sect.h),
                SECTION_MAP_READ | SECTION_MAP_WRITE | SECTION_QUERY | SECTION_MAP_EXECUTE,
                ptr::addr_of_mut!(obj_attr),
                &section_max_size,
                PAGE_EXECUTE_READWRITE,
                SEC_COMMIT,
                ptr::null_mut(),
            );
            if status < 0 {
                return Err(anyhow!("Failed creating DynamicCodeSection {status:08x}"));
            }

            // Map it with write permissions so we can write to it
            let mut section_offset: i64 = 0;
            let mut view_size: usize = 0;
            let mut map_base = ptr::null_mut();
            let status = NtMapViewOfSection(
                sect.h,
                GetCurrentProcess(),
                ptr::addr_of_mut!(map_base),
                0,
                data.len(),
                ptr::addr_of_mut!(section_offset),
                ptr::addr_of_mut!(view_size),
                ViewUnmap,
                0,
                PAGE_READWRITE,
            );
            if status < 0 {
                return Err(anyhow!("Failed to map DynamicCodeSection {status:08x}"));
            }

            if view_size < data.len() {
                return Err(anyhow!("Section is too small"));
            }

            // Copy the input buffer
            let section_data = std::slice::from_raw_parts_mut(map_base as *mut u8, data.len());
            section_data.clone_from_slice(data);
            sect.view_size = view_size;

            // Unmap our data view
            NtUnmapViewOfSection(GetCurrentProcess(), map_base);
        }

        Ok(sect)
    }

    pub fn handle(&self) -> HANDLE {
        self.h
    }

    pub fn data_size(&self) -> usize {
        self.data_size
    }

    pub fn view_size(&self) -> usize {
        self.view_size
    }
}

impl Drop for DynamicCodeSection {
    fn drop(&mut self) {
        unsafe {
            if !self.h.is_null() {
                CloseHandle(self.h);
            }
        }
    }
}

pub struct Process {
    h: HANDLE,
}

/// Closes the wrapped handle when dropped.
struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

struct TerminateOnDrop<'a>(&'a Process);

impl<'a> Drop for TerminateOnDrop<'a> {
    fn drop(&mut self) {
        let ok = unsafe { TerminateProcess(self.0.handle(), 0) };
        if ok == 0 {
            log!(
                "Failed to terminate process {:p}: {}",
                self.0,
                io::Error::last_os_error()
            );
        }
    }
}

pub trait MemRegion {
    fn addr(&self) -> usize;
    fn size(&self) -> usize;
    fn end_addr(&self) -> usize {
        self.addr().saturating_add(self.size())
    }
    fn prot(&self) -> u32;

    fn is_image(&self) -> bool;
    fn is_free(&self) -> bool;
}

impl MemRegion for MEMORY_BASIC_INFORMATION {
    fn addr(&self) -> usize {
        self.BaseAddress as usize
    }

    fn size(&self) -> usize {
        self.RegionSize
    }

    fn prot(&self) -> u32 {
        self.Protect
    }

    fn is_image(&self) -> bool {
        self.Type == SEC_IMAGE
    }

    fn is_free(&self) -> bool {
        self.State == MEM_FREE
    }
}

pub struct MemRegionIter<'a> {
    proc: &'a Process,
    curr_address: usize,
    end_address: usize,
}

impl<'a> MemRegionIter<'a> {
    pub fn new(proc: &'a Process) -> Self {
        Self {
            proc,
            curr_address: 0,
            end_address: system_info().max_application_address,
        }
    }
}

impl<'a> Iterator for MemRegionIter<'a> {
    type Item = MEMORY_BASIC_INFORMATION;
    fn next(&mut self) -> Option<Self::Item> {
        if self.curr_address < self.end_address {
            let mbi = self
                .proc
                .virtual_query(self.curr_address)
                .inspect_err(|e| log!("Virtual query {:x} failed {e:#}", self.curr_address))
                .ok()?;
            self.curr_address = mbi.end_addr();
            return Some(mbi);
        }

        None
    }
}

fn winapi_str(input: &str) -> Vec<u16> {
    OsStr::new(input)
        .encode_wide()
        .chain(Some(0))
        .collect::<Vec<u16>>()
}

impl Process {
    pub fn new_from_path(path: &str, args: &str, current_dir: &str) -> Result<(Self, HANDLE)> {
        unsafe {
            let mut process_info: PROCESS_INFORMATION = mem::zeroed();
            let startup_info = STARTUPINFOW {
                cb: mem::size_of::<STARTUPINFOW>() as u32,
                ..mem::zeroed()
            };

            let win_path = winapi_str(path);
            // CreateProcessW takes args by mutable pointer for whatever reason
            let mut win_args = winapi_str(args);
            let win_dir = winapi_str(current_dir);

            let success = CreateProcessW(
                win_path.as_ptr(),
                win_args.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                FALSE,
                CREATE_SUSPENDED,
                ptr::null(),
                win_dir.as_ptr(),
                &startup_info,
                &mut process_info,
            );

            if success == FALSE {
                return Err(anyhow!(
                    "Failed to create process {}: {}",
                    path,
                    io::Error::last_os_error()
                ));
            }

            Ok((
                Self {
                    h: process_info.hProcess,
                },
                process_info.hThread,
            ))
        }
    }

    pub fn handle(&self) -> HANDLE {
        self.h
    }

    pub fn wait(&self, milliseconds: u32) {
        unsafe {
            WaitForSingleObject(self.h, milliseconds);
        }
    }

    pub fn exit_code(&self) -> Result<u32> {
        unsafe {
            let mut code = 0;
            let ok = GetExitCodeProcess(self.h, &mut code);
            if ok == 0 {
                Err(io::Error::last_os_error().into())
            } else {
                Ok(code)
            }
        }
    }

    /// Forcibly terminates the process, making it exit with `exit_code`. Succeeds without doing
    /// anything if the process has already exited.
    ///
    /// This only starts the termination, use `wait` to find out when the process is actually gone.
    pub fn terminate(&self, exit_code: u32) -> Result<()> {
        unsafe {
            if TerminateProcess(self.h, exit_code) == FALSE {
                let err = io::Error::last_os_error();
                // Terminating a process that has already exited is an error, but one that leaves
                // things in the state the caller wanted.
                if WaitForSingleObject(self.h, 0) != WAIT_OBJECT_0 {
                    return Err(anyhow::Error::from(err).context("TerminateProcess failed"));
                }
            }
        }

        Ok(())
    }

    pub fn virtual_query(&self, addr: usize) -> Result<MEMORY_BASIC_INFORMATION> {
        unsafe {
            let mut mbi: MEMORY_BASIC_INFORMATION = std::mem::zeroed();
            let bytes = VirtualQueryEx(self.h, addr as *const _, &mut mbi, mem::size_of_val(&mbi));

            if bytes == 0 {
                return Err(io::Error::last_os_error().into());
            }

            Ok(mbi)
        }
    }

    pub fn read(&self, addr: usize, length: usize) -> Result<Vec<u8>> {
        let mut buffer: Vec<u8> = vec![0u8; length];

        unsafe {
            if ReadProcessMemory(
                self.h,
                addr as *const _,
                buffer.as_mut_ptr() as *mut _,
                length,
                ptr::null_mut(),
            ) == FALSE
            {
                return Err(anyhow::Error::from(io::Error::last_os_error())).with_context(|| {
                    format!("ReadProcessMemory({:x} Len:{:x}) failed", addr, length,)
                });
            }
        }

        Ok(buffer)
    }

    pub fn read_struct<T: Sized>(&self, addr: usize, obj: *mut T) -> Result<()> {
        unsafe {
            if ReadProcessMemory(
                self.h,
                addr as *const _,
                obj as *mut _,
                mem::size_of::<T>(),
                ptr::null_mut(),
            ) == FALSE
            {
                return Err(anyhow::Error::from(io::Error::last_os_error())).with_context(|| {
                    format!(
                        "ReadProcessMemory({:x} Len:{:x}) failed",
                        addr,
                        mem::size_of::<T>(),
                    )
                });
            }
        }

        Ok(())
    }

    pub fn write(&self, addr: usize, data: &[u8]) -> Result<usize> {
        unsafe {
            let mut written = 0usize;
            let result = WriteProcessMemory(
                self.h,
                addr as *const _,
                data.as_ptr() as *const _,
                data.len(),
                &mut written,
            );
            if result == FALSE {
                return Err(anyhow::Error::from(io::Error::last_os_error())).with_context(|| {
                    format!("WriteProcessMemory({:x} Len:{:x}) failed", addr, data.len(),)
                });
            }

            Ok(written)
        }
    }

    pub fn protect(&self, addr: usize, length: usize, prot: u32) -> Result<u32> {
        unsafe {
            let mut old_prot = 0u32;
            if VirtualProtectEx(self.h, addr as *const _, length, prot, &mut old_prot) == FALSE {
                return Err(anyhow::Error::from(io::Error::last_os_error())).with_context(|| {
                    format!(
                        "VirtualProtect({:x} Len:{:x} Prot:{:x}) failed",
                        addr, length, prot
                    )
                });
            }

            Ok(old_prot)
        }
    }

    pub fn map_entire_section(
        &self,
        section: &DynamicCodeSection,
        min_start_addr: Option<usize>,
        prot: u32,
    ) -> Option<usize> {
        self.iter_free_regions().find_map(|m| {
            // Make sure we have enough room
            if m.size() < section.view_size() {
                return None;
            }

            // If the user request to be after an address
            if let Some(min_start) = min_start_addr
                && m.addr() < min_start
            {
                return None;
            }

            let mut dest_addr: usize = m.addr();
            if m.addr() & (allocation_granularity() - 1) != 0 {
                // See if we can find a slice
                dest_addr = align_up_by(m.addr(), allocation_granularity());
                let delta = dest_addr - m.addr();
                if delta > m.size() {
                    return None;
                }

                if section.view_size() > m.size() - delta {
                    return None;
                }
            }

            unsafe {
                let mut view_size: usize = section.view_size();
                let mut section_offset: i64 = 0;
                let status = NtMapViewOfSection(
                    section.handle(),
                    self.h,
                    ptr::addr_of_mut!(dest_addr) as *mut *mut _,
                    0,
                    section.view_size(),
                    ptr::addr_of_mut!(section_offset),
                    ptr::addr_of_mut!(view_size),
                    ViewUnmap,
                    0,
                    prot,
                );
                if status < 0 {
                    log!("NtMapViewOfSection failed {status:08x}");
                    return None;
                }
            }

            Some(dest_addr)
        })
    }

    pub fn iter_regions(&self) -> MemRegionIter<'_> {
        MemRegionIter::new(self)
    }

    pub fn iter_free_regions(&self) -> impl Iterator<Item = MEMORY_BASIC_INFORMATION> + '_ {
        MemRegionIter::new(self).filter(|m| m.is_free())
    }

    fn read_image_header<T: MemRegion>(&self, region: &T) -> Result<Option<Box<dyn PeImage>>> {
        // Read the DOS header
        let mut dos_hdr: IMAGE_DOS_HEADER = unsafe { mem::zeroed() };
        if self
            .read_struct(region.addr(), ptr::addr_of_mut!(dos_hdr))
            .is_err()
        {
            return Ok(None);
        }
        if dos_hdr.e_magic != IMAGE_DOS_SIGNATURE {
            // Something unrelated? Having few of such image regions seems to be expected.
            return Ok(None);
        }

        // Read the FileHeader header
        let nt_header_addr = region.addr() + dos_hdr.e_lfanew as usize;
        // The FileHeader follows the four-byte signature in both PE32 and PE32+.
        let file_header_addr = nt_header_addr + 4;
        let mut file_header: IMAGE_FILE_HEADER = unsafe { mem::zeroed() };
        self.read_struct(file_header_addr, ptr::addr_of_mut!(file_header))
            .context("Reading image header")?;

        // Get the appropriate NT header structure
        let nt_header_data = self
            .read(
                nt_header_addr,
                match file_header.Machine {
                    IMAGE_FILE_MACHINE_AMD64 => mem::size_of::<IMAGE_NT_HEADERS64>(),
                    IMAGE_FILE_MACHINE_I386 => mem::size_of::<IMAGE_NT_HEADERS32>(),
                    x => return Err(anyhow!("Invalid image header machine {x:x}")),
                },
            )
            .context("Reading NT header")?;

        let nt_header: Box<dyn PeImage> = match file_header.Machine {
            IMAGE_FILE_MACHINE_AMD64 => unsafe {
                Box::new(mem::transmute_copy::<
                    [u8; mem::size_of::<IMAGE_NT_HEADERS64>()],
                    IMAGE_NT_HEADERS64,
                >(&nt_header_data[..].try_into()?))
            },
            IMAGE_FILE_MACHINE_I386 => unsafe {
                Box::new(mem::transmute_copy::<
                    [u8; mem::size_of::<IMAGE_NT_HEADERS32>()],
                    IMAGE_NT_HEADERS32,
                >(&nt_header_data[..].try_into()?))
            },
            x => return Err(anyhow!("Invalid image header machine {x:x}")),
        };

        if !nt_header.valid_signature() {
            return Err(anyhow!("NT header has invalid signature"));
        }

        Ok(Some(nt_header))
    }

    pub fn iter_images<'a>(
        &'a self,
    ) -> impl Iterator<Item = (MEMORY_BASIC_INFORMATION, Box<dyn PeImage + 'static>)> + 'a {
        self.iter_regions().filter_map(|m| {
            if !m.is_image() {
                return None;
            }

            match self.read_image_header(&m) {
                Ok(o) => o.map(|img| (m, img)),
                Err(e) => {
                    log!("Failed to read image header @ {:x} {e:#}", m.addr());
                    None
                }
            }
        })
    }
}

unsafe impl Send for Process {}
unsafe impl Sync for Process {}

impl Drop for Process {
    fn drop(&mut self) {
        unsafe {
            if !self.h.is_null() {
                CloseHandle(self.h);
            }
        }
    }
}

impl Finalize for Process {
    fn finalize<'a, C: Context<'a>>(self, _: &mut C) {
        // No JS cleanup needed.
    }
}

fn find_ntdll(proc: &Process, machine: u16) -> Option<usize> {
    proc.iter_images().find_map(|(m, img)| {
        if !img.is_dll() || img.machine() != machine {
            return None;
        }

        let exp_dd = img.export_dd()?;
        let mut exp_dir: IMAGE_EXPORT_DIRECTORY = unsafe { mem::zeroed() };
        proc.read_struct(
            m.addr() + exp_dd.VirtualAddress as usize,
            ptr::addr_of_mut!(exp_dir),
        )
        .ok()?;

        let exp_name_addr = m.addr() + exp_dir.Name as usize;
        match proc.read(exp_name_addr, "ntdll.dll\0".len()) {
            Ok(name) if name.eq_ignore_ascii_case(b"ntdll.dll\0") => Some(m.addr()),
            _ => None,
        }
    })
}

fn find_exe(proc: &Process) -> Option<(usize, Box<dyn PeImage>)> {
    proc.iter_images().find_map(|(m, img)| {
        if img.is_dll() {
            return None;
        }
        Some((m.addr(), img))
    })
}

fn read_img_tls<T: PeImage + ?Sized>(
    proc: &Process,
    img_base: usize,
    img: &T,
) -> Result<Box<dyn PeTLS>> {
    let tls_dd = img.tls_dd().context("No TLS data directory")?;
    let tls_data = proc.read(
        img_base + tls_dd.VirtualAddress as usize,
        tls_dd.Size as usize,
    )?;
    match img.is64bit() {
        true => unsafe {
            Ok(Box::new(mem::transmute_copy::<
                [u8; mem::size_of::<IMAGE_TLS_DIRECTORY64>()],
                IMAGE_TLS_DIRECTORY64,
            >(&tls_data[..].try_into()?)))
        },
        false => unsafe {
            Ok(Box::new(mem::transmute_copy::<
                [u8; mem::size_of::<IMAGE_TLS_DIRECTORY32>()],
                IMAGE_TLS_DIRECTORY32,
            >(&tls_data[..].try_into()?)))
        },
    }
}

fn read_proc_pointer<T: PeImage + ?Sized>(proc: &Process, addr: usize, img: &T) -> Result<usize> {
    match img.is64bit() {
        true => {
            let data = proc.read(addr, mem::size_of::<u64>())?;
            Ok(u64::from_le_bytes(data.try_into().unwrap()) as usize)
        }
        false => {
            let data = proc.read(addr, mem::size_of::<u32>())?;
            Ok(u32::from_le_bytes(data.try_into().unwrap()) as usize)
        }
    }
}

fn write_proc_pointer<T: PeImage + ?Sized>(
    proc: &Process,
    addr: usize,
    value: usize,
    img: &T,
) -> Result<usize> {
    match img.is64bit() {
        true => proc.write(addr, &(value as u64).to_le_bytes()),
        false => proc.write(addr, &(value as u32).to_le_bytes()),
    }
}

/// Lets a suspended thread start running.
fn resume_thread(thread: HANDLE) -> Result<()> {
    // ResumeThread returns the thread's previous suspend count, or -1 if it failed
    if unsafe { ResumeThread(thread) } == u32::MAX {
        return Err(io::Error::last_os_error().into());
    }

    Ok(())
}

fn start_injected(
    exe_path: &str,
    args: &str,
    current_dir: &str,
    dll_path: &str,
    func_name: &str,
) -> Result<Process> {
    let dll_path = shellcode::encode_dll_path(dll_path)?;

    // Start the new process
    let (proc, main_thread) =
        Process::new_from_path(exe_path, args, current_dir).context("Failed to create process")?;
    let main_thread = OwnedHandle(main_thread);
    log!("Process created");
    let terminate_on_err = TerminateOnDrop(&proc);

    // Locate the exe image
    let (exe_base, exe_img) = find_exe(&proc).context("Failed to locate EXE image")?;

    // Locate the corresponding NTDLL
    let ntdll_base =
        find_ntdll(&proc, exe_img.machine()).context("Failed to locate NTDLL image")?;

    // Get the EXE image TLS
    log!("Locating first TLS callback, exe base {exe_base:x}, ntdll base {ntdll_base:x}");
    let exe_tls =
        read_img_tls(&proc, exe_base, exe_img.as_ref()).context("Failed reading Exe TLS")?;
    let tls_first_cb = read_proc_pointer(&proc, exe_tls.addr_of_callbacks(), exe_img.as_ref())
        .context("Failed reading Exe first TLS callback")?;
    // Relocate the callback
    let tls_first_cb = tls_first_cb - exe_img.imagebase() + exe_base;
    log!("First TLS CB found: {tls_first_cb:x}");

    // Build the inject shellcode
    let injected_code = DynamicCodeSection::new(
        &build_injected_code(
            exe_img.is64bit(),
            ntdll_base,
            tls_first_cb,
            dll_path,
            func_name,
        )[..],
    )
    .context("Failed to build DynamicCodeSection")?;

    // Insert our shellcode to the process
    let injected_code_base = proc
        .map_entire_section(&injected_code, Some(exe_base), PAGE_EXECUTE_READWRITE)
        .context("Failed to map section")?;
    log!("Shellcode mapped into process at {injected_code_base:x}");

    // Patch the TLS first callback to point to our shellcode
    let addr_of_callbacks = exe_tls.addr_of_callbacks();
    log!("Writing new TLS callback to {addr_of_callbacks:x}");
    let _ = proc
        .protect(
            addr_of_callbacks,
            match exe_img.is64bit() {
                true => mem::size_of::<u64>(),
                false => mem::size_of::<u32>(),
            },
            PAGE_EXECUTE_WRITECOPY,
        )
        .context("Failed to protect TLS Callback Array")?;
    let _ = write_proc_pointer(
        &proc,
        exe_tls.addr_of_callbacks(),
        injected_code_base,
        exe_img.as_ref(),
    )
    .context("Failed to patch TLS callback entry")?;
    log!("TLS callback patched, resuming process..");

    // Resume the process. If this fails it gets terminated rather than being left suspended forever.
    resume_thread(main_thread.0).context("Failed to resume process")?;

    mem::forget(terminate_on_err);
    Ok(proc)
}

/// Just a failsafe to prevent too many threads from being spawned and leaked.
static INJECT_THREAD_COUNT: AtomicUsize = AtomicUsize::new(0);

struct DecrementInjectThreadCount;

impl Drop for DecrementInjectThreadCount {
    fn drop(&mut self) {
        INJECT_THREAD_COUNT.fetch_sub(1, Ordering::Relaxed);
    }
}

fn launch(mut cx: FunctionContext) -> JsResult<JsPromise> {
    let cx = &mut cx;
    let channel = cx.channel();
    let params = cx.argument::<JsObject>(0)?;
    let mut get_string = |name| Ok(params.get::<JsString, _, _>(cx, name)?.value(cx));
    let path = get_string("appPath")?;
    let args = get_string("args")?;
    let current_dir = get_string("currentDir")?;
    let dll_path = get_string("dllPath")?;
    let func = get_string("dllFunc")?;

    let log_callback = params.get::<JsFunction, _, _>(cx, "logCallback")?;
    let log_callback = log_callback.root(cx);
    let log_callback = LogCallback::new(channel.clone(), log_callback);

    let (deferred, promise) = cx.promise();
    if INJECT_THREAD_COUNT.load(Ordering::Relaxed) > 10 {
        // ???? Something is not working, but not sure what we can do.
        // So just throw an error and don't create more threads as long as the existing
        // ones are still running. Hopefully they exit at some point.
        return cx.throw_error("Inject thread limit reached");
    }
    std::thread::spawn(move || {
        LOG_CALLBACK.with(|cb| {
            *cb.borrow_mut() = Some(log_callback);
        });
        INJECT_THREAD_COUNT.fetch_add(1, Ordering::Relaxed);
        let _decrement_on_func_exit = DecrementInjectThreadCount;
        let result = std::panic::catch_unwind(|| {
            start_injected(&path, &args, &current_dir, &dll_path, &func)
        });
        let result = match result {
            Ok(res) => res,
            Err(panic) => {
                if let Some(msg) = panic.downcast_ref::<String>() {
                    Err(anyhow!("Inject thread panicked with message {}", msg))
                } else if let Some(msg) = panic.downcast_ref::<&'static str>() {
                    Err(anyhow!("Inject thread panicked with message {}", msg))
                } else {
                    Err(anyhow!("Inject thread panicked with unknown panic payload"))
                }
            }
        };
        let _ = deferred.try_settle_with(&channel, move |mut cx| match result {
            Ok(process) => Ok(cx.boxed(Arc::new(process))),
            Err(e) => {
                let msg = format!("{:?}", e);
                cx.throw_error(msg)
            }
        });
    });
    Ok(promise)
}

fn wait_for_exit(mut cx: FunctionContext) -> JsResult<JsPromise> {
    let cx = &mut cx;
    let process = cx.argument::<JsBox<Arc<Process>>>(0)?;
    let process = Arc::clone(&process);
    let channel = cx.channel();
    let (deferred, promise) = cx.promise();
    // Spawning a new thread for this is a bit silly, but let's assume there's not
    // going to be hundred different processes that are being waited on simultaneously.
    // A better solution would use/integrate with something that uses WaitForMultipleObjects.
    std::thread::spawn(move || {
        INJECT_THREAD_COUNT.fetch_add(1, Ordering::Relaxed);
        let _decrement_on_func_exit = DecrementInjectThreadCount;
        process.wait(INFINITE);
        let result = process.exit_code();
        let _ = deferred.try_settle_with(&channel, move |mut cx| match result {
            Ok(exit_code) => Ok(cx.number(exit_code)),
            Err(e) => {
                let msg = format!("{:?}", e);
                cx.throw_error(msg)
            }
        });
    });
    Ok(promise)
}

/// The exit code given to processes that are forcibly terminated through `terminate`.
const TERMINATED_EXIT_CODE: u32 = 1;

fn terminate(mut cx: FunctionContext) -> JsResult<JsUndefined> {
    let process = cx.argument::<JsBox<Arc<Process>>>(0)?;
    match process.terminate(TERMINATED_EXIT_CODE) {
        Ok(()) => Ok(cx.undefined()),
        Err(e) => {
            let msg = format!("{:?}", e);
            cx.throw_error(msg)
        }
    }
}

#[neon::main]
fn main(mut cx: ModuleContext) -> NeonResult<()> {
    cx.export_function("launch", launch)?;
    cx.export_function("waitForExit", wait_for_exit)?;
    cx.export_function("terminate", terminate)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::Foundation::ERROR_INVALID_HANDLE;

    use super::*;

    /// Starts a process that stays suspended, so it sticks around until something terminates it.
    fn suspended_process() -> (Process, OwnedHandle) {
        let cmd = std::env::var("ComSpec").expect("ComSpec should be set on Windows");
        let (process, main_thread) = Process::new_from_path(&cmd, "", ".").unwrap();
        (process, OwnedHandle(main_thread))
    }

    #[test]
    fn resume_thread_reports_failure() {
        let err = resume_thread(ptr::null_mut()).unwrap_err();

        let os_err = err.downcast_ref::<io::Error>().unwrap();
        assert_eq!(os_err.raw_os_error(), Some(ERROR_INVALID_HANDLE as i32));
    }

    #[test]
    fn resume_thread_lets_a_suspended_process_run() {
        // With these arguments cmd.exe exits by itself as soon as it's allowed to run
        let cmd = std::env::var("ComSpec").expect("ComSpec should be set on Windows");
        let (process, main_thread) =
            Process::new_from_path(&cmd, "cmd.exe /c exit 7", ".").unwrap();
        let main_thread = OwnedHandle(main_thread);
        let _terminate_if_test_fails = TerminateOnDrop(&process);

        resume_thread(main_thread.0).unwrap();
        process.wait(10_000);

        assert_eq!(process.exit_code().unwrap(), 7);
    }

    #[test]
    fn terminate_ends_a_running_process_with_the_given_exit_code() {
        let (process, _main_thread) = suspended_process();
        let _terminate_if_test_fails = TerminateOnDrop(&process);

        process.terminate(1234).unwrap();
        process.wait(10_000);

        assert_eq!(process.exit_code().unwrap(), 1234);
    }

    #[test]
    fn terminate_succeeds_for_a_process_that_already_exited() {
        let (process, _main_thread) = suspended_process();
        let _terminate_if_test_fails = TerminateOnDrop(&process);
        process.terminate(1234).unwrap();
        process.wait(10_000);

        process.terminate(5678).unwrap();

        assert_eq!(process.exit_code().unwrap(), 1234);
    }
}
