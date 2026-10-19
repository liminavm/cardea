// SPDX-License-Identifier: MIT
// Copyright © 2026 Gustavo Noronha Silva

//! The boot services table (UEFI 2.10 §7): argument checking and translation onto the
//! firmware's memory, event, protocol and image modules. The status codes live here: each
//! module answers with its own error, and the tables at the top turn them into what the
//! specification says.

use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr::null_mut;

use r_efi::efi::{self, Boolean, Event, Guid, Handle, Status, Tpl};
use r_efi::protocols::device_path as dp;

use super::{devpath, events, handles, image, tables};
use crate::abi::{self, InOut, Out, status};
use crate::mem;
use crate::sync::Global;

/// Size of the descriptors GetMemoryMap returns. Larger than `EFI_MEMORY_DESCRIPTOR`, as edk2's
/// are, so an image that walks the map with `sizeof` instead of DescriptorSize breaks loudly here
/// rather than on some other firmware.
pub const DESCRIPTOR_SIZE: usize = core::mem::size_of::<efi::MemoryDescriptor>() + 8;

/// The memory map's errors are a foreign type, so the table is a function.
fn mem_status(e: mem::Error) -> Status {
    match e {
        mem::Error::OutOfResources => Status::OUT_OF_RESOURCES,
        mem::Error::NotFound => Status::NOT_FOUND,
        mem::Error::InvalidParameter => Status::INVALID_PARAMETER,
    }
}

impl From<handles::Error> for Status {
    fn from(e: handles::Error) -> Status {
        match e {
            handles::Error::NoSuchHandle | handles::Error::Duplicate => Status::INVALID_PARAMETER,
            handles::Error::NotInstalled => Status::NOT_FOUND,
            handles::Error::InUse => Status::ACCESS_DENIED,
            handles::Error::OutOfResources => Status::OUT_OF_RESOURCES,
        }
    }
}

impl From<events::Error> for Status {
    fn from(e: events::Error) -> Status {
        match e {
            events::Error::NoSuchEvent | events::Error::Invalid | events::Error::NotWaitable => {
                Status::INVALID_PARAMETER
            }
            events::Error::WrongTpl => Status::UNSUPPORTED,
            events::Error::NotReady => Status::NOT_READY,
            events::Error::OutOfResources => Status::OUT_OF_RESOURCES,
        }
    }
}

impl From<tables::Error> for Status {
    fn from(e: tables::Error) -> Status {
        match e {
            tables::Error::NotInstalled => Status::NOT_FOUND,
            tables::Error::Full => Status::OUT_OF_RESOURCES,
        }
    }
}

fn valid_alloc_type(kind: u32) -> bool {
    kind < efi::UNACCEPTED_MEMORY_TYPE
        && kind != efi::CONVENTIONAL_MEMORY
        && kind != efi::PERSISTENT_MEMORY
        || kind >= 0x7000_0000
}

unsafe extern "efiapi" fn raise_tpl(new: Tpl) -> Tpl {
    events::raise_tpl(new)
}

unsafe extern "efiapi" fn restore_tpl(old: Tpl) {
    events::restore_tpl(old)
}

unsafe extern "efiapi" fn allocate_pages(
    how: efi::AllocateType,
    kind: efi::MemoryType,
    pages: usize,
    addr: *mut efi::PhysicalAddress,
) -> Status {
    // SAFETY: the caller's in/out address (abi contract).
    let (Some(mut addr), true) = (unsafe { InOut::new(addr) }, valid_alloc_type(kind)) else {
        return Status::INVALID_PARAMETER;
    };
    match mem::allocate_image_pages(how, kind, pages as u64, addr.get()) {
        Ok(a) => {
            addr.set(a);
            Status::SUCCESS
        }
        Err(e) => mem_status(e),
    }
}

unsafe extern "efiapi" fn free_pages(addr: efi::PhysicalAddress, pages: usize) -> Status {
    status(mem::free_image_pages(addr, pages as u64).map_err(mem_status))
}

unsafe extern "efiapi" fn get_memory_map(
    size: *mut usize,
    map: *mut efi::MemoryDescriptor,
    key: *mut usize,
    desc_size: *mut usize,
    desc_version: *mut u32,
) -> Status {
    // SAFETY: the caller's in/out size (abi contract).
    let Some(mut size) = (unsafe { InOut::new(size) }) else {
        return Status::INVALID_PARAMETER;
    };
    // SAFETY: the caller's optional out-parameters (abi contract).
    if let Some(mut d) = unsafe { Out::new(desc_size) } {
        d.set(DESCRIPTOR_SIZE);
    }
    // SAFETY: as above.
    if let Some(mut v) = unsafe { Out::new(desc_version) } {
        v.set(efi::MEMORY_DESCRIPTOR_VERSION);
    }
    mem::MEMORY.with(|m| {
        let regions = m.map.regions();
        let needed = regions.len() * DESCRIPTOR_SIZE;
        let have = size.get();
        size.set(needed);
        if have < needed {
            return Status::BUFFER_TOO_SMALL;
        }
        // SAFETY: the caller's buffer, which it said holds `have >= needed` bytes (abi
        // contract); bytes need no alignment.
        let Some(out) = (unsafe { abi::slice_mut(map as *mut u8, needed) }) else {
            return Status::INVALID_PARAMETER;
        };
        for (d, r) in out
            .as_chunks_mut::<DESCRIPTOR_SIZE>()
            .0
            .iter_mut()
            .zip(regions)
        {
            write_descriptor(d, r);
        }
        // SAFETY: the caller's optional out-parameter (abi contract).
        if let Some(mut k) = unsafe { Out::new(key) } {
            k.set(m.map.key);
        }
        Status::SUCCESS
    })
}

/// One `EFI_MEMORY_DESCRIPTOR` (UEFI 2.10 §7.2.3), laid out as the C structure is on this
/// little-endian target, followed by zeroes up to `DESCRIPTOR_SIZE`.
fn write_descriptor(d: &mut [u8; DESCRIPTOR_SIZE], r: &cardea_memmap::Region) {
    d.fill(0);
    d[0..4].copy_from_slice(&r.kind.to_le_bytes());
    d[8..16].copy_from_slice(&r.start().to_le_bytes());
    // The virtual start (16..24) stays zero until SetVirtualAddressMap.
    d[24..32].copy_from_slice(&r.pages().to_le_bytes());
    d[32..40].copy_from_slice(&r.attrs.to_le_bytes());
}

unsafe extern "efiapi" fn allocate_pool(
    kind: efi::MemoryType,
    size: usize,
    buf: *mut *mut c_void,
) -> Status {
    // SAFETY: the caller's out-parameter (abi contract).
    let (Some(mut buf), true) = (unsafe { Out::new(buf) }, valid_alloc_type(kind)) else {
        return Status::INVALID_PARAMETER;
    };
    match mem::allocate_pool(kind, size) {
        Ok(p) => {
            buf.set(p as *mut c_void);
            Status::SUCCESS
        }
        Err(e) => mem_status(e),
    }
}

unsafe extern "efiapi" fn free_pool(buf: *mut c_void) -> Status {
    status(mem::free_pool(buf as *mut u8).map_err(mem_status))
}

unsafe extern "efiapi" fn create_event(
    kind: u32,
    tpl: Tpl,
    notify: Option<efi::EventNotify>,
    ctx: *mut c_void,
    event: *mut Event,
) -> Status {
    // SAFETY: the caller's arguments, forwarded unchanged with no group.
    unsafe { create_event_ex(kind, tpl, notify, ctx, core::ptr::null(), event) }
}

unsafe extern "efiapi" fn create_event_ex(
    kind: u32,
    tpl: Tpl,
    notify: Option<efi::EventNotify>,
    ctx: *const c_void,
    group: *const Guid,
    event: *mut Event,
) -> Status {
    // SAFETY: the caller's out-parameter (abi contract).
    let Some(mut event) = (unsafe { Out::new(event) }) else {
        return Status::INVALID_PARAMETER;
    };
    // SAFETY: the caller's optional group GUID (abi contract).
    let group = unsafe { abi::read(group) };
    if group.is_some()
        && (kind == efi::EVT_SIGNAL_EXIT_BOOT_SERVICES
            || kind == efi::EVT_SIGNAL_VIRTUAL_ADDRESS_CHANGE)
    {
        return Status::INVALID_PARAMETER;
    }
    match events::create(kind, tpl, notify, ctx as *mut c_void, group) {
        Ok(e) => {
            event.set(e);
            Status::SUCCESS
        }
        Err(e) => e.into(),
    }
}

unsafe extern "efiapi" fn set_timer(event: Event, kind: efi::TimerDelay, time: u64) -> Status {
    status(events::set_timer(event, kind, time))
}

unsafe extern "efiapi" fn wait_for_event(n: usize, list: *mut Event, index: *mut usize) -> Status {
    // The count is the caller's word, bounded only by what a slice can span; the events are
    // read in place, never copied.
    // SAFETY: the caller's event array of `n` entries (abi contract).
    let (Some(evs), false) = (unsafe { abi::slice(list, n) }, n == 0) else {
        return Status::INVALID_PARAMETER;
    };
    // SAFETY: the caller's optional out-parameter (abi contract).
    let mut index = unsafe { Out::new(index) };
    let (i, s) = match events::wait(evs) {
        Ok(i) => (i, Status::SUCCESS),
        // The index names the event that could not be waited on (edk2's CoreWaitForEvent).
        Err((i, e)) => (i, e.into()),
    };
    if let Some(index) = &mut index {
        index.set(i);
    }
    s
}

unsafe extern "efiapi" fn signal_event(event: Event) -> Status {
    status(events::signal_event(event))
}

unsafe extern "efiapi" fn close_event(event: Event) -> Status {
    let s = status(events::close(event));
    if s == Status::SUCCESS {
        handles::DB.with(|db| db.notifies.retain(|n| n.event != event));
    }
    s
}

unsafe extern "efiapi" fn check_event(event: Event) -> Status {
    status(events::check(event))
}

pub fn signal_all(evs: Vec<Event>) {
    for e in evs {
        events::signal(e);
    }
}

unsafe extern "efiapi" fn install_protocol_interface(
    handle: *mut Handle,
    guid: *mut Guid,
    kind: efi::InterfaceType,
    iface: *mut c_void,
) -> Status {
    // SAFETY: the caller's in/out handle and its GUID (abi contract).
    let (Some(mut handle), Some(guid)) =
        (unsafe { InOut::new(handle) }, unsafe { abi::read(guid) })
    else {
        return Status::INVALID_PARAMETER;
    };
    if kind != efi::NATIVE_INTERFACE {
        return Status::INVALID_PARAMETER;
    }
    let mut h = handle.get();
    if !h.is_null() && !handles::DB.with(|db| db.is_handle(h)) {
        return Status::INVALID_PARAMETER;
    }
    match handles::install(&mut h, guid, iface) {
        Ok(evs) => {
            handle.set(h);
            signal_all(evs);
            Status::SUCCESS
        }
        Err(e) => e.into(),
    }
}

unsafe extern "efiapi" fn reinstall_protocol_interface(
    handle: Handle,
    guid: *mut Guid,
    old: *mut c_void,
    new: *mut c_void,
) -> Status {
    // SAFETY: the caller's GUID (abi contract).
    let Some(guid) = (unsafe { abi::read(guid) }) else {
        return Status::INVALID_PARAMETER;
    };
    match handles::reinstall(handle, &guid, old, new) {
        Ok(evs) => {
            signal_all(evs);
            Status::SUCCESS
        }
        Err(e) => e.into(),
    }
}

unsafe extern "efiapi" fn uninstall_protocol_interface(
    handle: Handle,
    guid: *mut Guid,
    iface: *mut c_void,
) -> Status {
    // SAFETY: the caller's GUID (abi contract).
    let Some(guid) = (unsafe { abi::read(guid) }) else {
        return Status::INVALID_PARAMETER;
    };
    status(handles::uninstall(handle, &guid, iface))
}

unsafe extern "efiapi" fn handle_protocol(
    handle: Handle,
    guid: *mut Guid,
    iface: *mut *mut c_void,
) -> Status {
    // SAFETY: the caller's arguments, forwarded unchanged to the service HandleProtocol is
    // defined by (UEFI 2.10 §7.3.7).
    unsafe {
        open_protocol(
            handle,
            guid,
            iface,
            image::firmware_handle(),
            null_mut(),
            efi::OPEN_PROTOCOL_BY_HANDLE_PROTOCOL,
        )
    }
}

unsafe extern "efiapi" fn register_protocol_notify(
    guid: *mut Guid,
    event: Event,
    registration: *mut *mut c_void,
) -> Status {
    // SAFETY: the caller's GUID and out-parameter (abi contract).
    let (Some(guid), Some(mut registration), true) = (
        unsafe { abi::read(guid) },
        unsafe { Out::new(registration) },
        events::exists(event),
    ) else {
        return Status::INVALID_PARAMETER;
    };
    let key = handles::DB.with(|db| {
        // The registration token is a value that was never one before; it is not an address.
        let key = db.new_key();
        handles::push(
            &mut db.notifies,
            handles::Notify {
                guid,
                event,
                key,
                pending: Vec::new(),
            },
        )
        .map(|()| key)
    });
    match key {
        Ok(key) => {
            registration.set(key);
            Status::SUCCESS
        }
        Err(e) => e.into(),
    }
}

fn locate(
    search: efi::LocateSearchType,
    guid: Option<Guid>,
    key: *mut c_void,
) -> Result<Vec<Handle>, Status> {
    let list = match search {
        efi::ALL_HANDLES => handles::DB.with(|db| -> Result<Vec<Handle>, handles::Error> {
            let mut out = Vec::new();
            for e in &db.handles {
                handles::push(&mut out, e.handle)?;
            }
            Ok(out)
        })?,
        efi::BY_PROTOCOL => {
            let guid = guid.ok_or(Status::INVALID_PARAMETER)?;
            handles::DB.with(|db| db.handles_with(&guid))?
        }
        efi::BY_REGISTER_NOTIFY => {
            if key.is_null() {
                return Err(Status::INVALID_PARAMETER);
            }
            // One handle per call, oldest first.
            handles::DB.with(|db| {
                db.notifies
                    .iter_mut()
                    .find(|n| n.key == key)
                    .and_then(|n| (!n.pending.is_empty()).then(|| n.pending.remove(0)))
                    .into_iter()
                    .collect::<Vec<Handle>>()
            })
        }
        _ => return Err(Status::INVALID_PARAMETER),
    };
    if list.is_empty() {
        Err(Status::NOT_FOUND)
    } else {
        Ok(list)
    }
}

unsafe extern "efiapi" fn locate_handle(
    search: efi::LocateSearchType,
    guid: *mut Guid,
    key: *mut c_void,
    size: *mut usize,
    buf: *mut Handle,
) -> Status {
    // SAFETY: the caller's in/out size (abi contract).
    let Some(mut size) = (unsafe { InOut::new(size) }) else {
        return Status::INVALID_PARAMETER;
    };
    // SAFETY: the caller's optional GUID (abi contract).
    let list = match locate(search, unsafe { abi::read(guid) }, key) {
        Ok(l) => l,
        Err(s) => return s,
    };
    let needed = list.len() * core::mem::size_of::<Handle>();
    let have = size.get();
    size.set(needed);
    if have < needed {
        return Status::BUFFER_TOO_SMALL;
    }
    // SAFETY: the caller's buffer, which it said holds `have >= needed` bytes (abi contract).
    let Some(out) = (unsafe { abi::slice_mut(buf, list.len()) }) else {
        return Status::INVALID_PARAMETER;
    };
    out.copy_from_slice(&list);
    Status::SUCCESS
}

unsafe extern "efiapi" fn locate_handle_buffer(
    search: efi::LocateSearchType,
    guid: *mut Guid,
    key: *mut c_void,
    count: *mut usize,
    buf: *mut *mut Handle,
) -> Status {
    // SAFETY: the caller's out-parameters (abi contract).
    let (Some(mut count), Some(mut buf)) = (unsafe { Out::new(count) }, unsafe { Out::new(buf) })
    else {
        return Status::INVALID_PARAMETER;
    };
    // Nothing found is a null buffer and a zero count (edk2's CoreLocateHandleBuffer), so a
    // caller that frees the buffer regardless frees nothing.
    count.set(0);
    buf.set(null_mut());
    // SAFETY: the caller's optional GUID (abi contract).
    let list = match locate(search, unsafe { abi::read(guid) }, key) {
        Ok(l) => l,
        Err(s) => return s,
    };
    match abi::pool_copy(&list) {
        Ok(p) => {
            buf.set(p);
            count.set(list.len());
            Status::SUCCESS
        }
        Err(_) => Status::OUT_OF_RESOURCES,
    }
}

/// The handle supporting `guid` whose device path is the longest prefix of `path`, and how many
/// bytes of `path` that prefix covers.
pub fn locate_device_path_in(guid: &Guid, path: &[u8]) -> Option<(Handle, usize)> {
    let candidates = handles::handles_with(guid);
    let mut best: Option<(Handle, usize)> = None;
    for h in candidates {
        let Some(p) = handles::interface(h, &dp::PROTOCOL_GUID) else {
            continue;
        };
        // SAFETY: an installed device path interface, which its installer keeps valid until it
        // uninstalls it (UEFI 2.10 §7.3.2).
        let hp = unsafe { crate::abi::device_path(p as *const dp::Protocol) };
        if let Some(n) = devpath::prefix_len(hp, path)
            && best.is_none_or(|(_, b)| n > b)
        {
            best = Some((h, n));
        }
    }
    best
}

unsafe extern "efiapi" fn locate_device_path(
    guid: *mut Guid,
    path: *mut *mut dp::Protocol,
    device: *mut Handle,
) -> Status {
    // SAFETY: the caller's GUID and in/out device path pointer (abi contract).
    let (Some(guid), Some(mut path)) = (unsafe { abi::read(guid) }, unsafe { InOut::new(path) })
    else {
        return Status::INVALID_PARAMETER;
    };
    let start = path.get();
    if start.is_null() {
        return Status::INVALID_PARAMETER;
    }
    // SAFETY: the caller's device path, ended by an end node (abi contract).
    let p = unsafe { crate::abi::device_path(start) };
    // SAFETY: the caller's optional out-parameter (abi contract).
    let device = unsafe { Out::new(device) };
    // A null Device is refused only once something matched (edk2's CoreLocateDevicePath).
    match (locate_device_path_in(&guid, p), device) {
        (Some(_), None) => Status::INVALID_PARAMETER,
        (Some((h, n)), Some(mut device)) => {
            device.set(h);
            path.set((start as *mut u8).wrapping_add(n) as *mut dp::Protocol);
            Status::SUCCESS
        }
        (None, _) => Status::NOT_FOUND,
    }
}

unsafe extern "efiapi" fn install_configuration_table(
    guid: *mut Guid,
    table: *mut c_void,
) -> Status {
    // SAFETY: the caller's GUID (abi contract).
    let Some(guid) = (unsafe { abi::read(guid) }) else {
        return Status::INVALID_PARAMETER;
    };
    status(tables::install(guid, table))
}

unsafe extern "efiapi" fn exit_boot_services(_image: Handle, key: usize) -> Status {
    events::signal_group(&efi::EVENT_GROUP_BEFORE_EXIT_BOOT_SERVICES);
    if mem::MEMORY.with(|m| m.map.key) != key {
        events::signal_group(&crate::tcg::EVENT_GROUP_EXIT_BOOT_SERVICES_FAILED);
        return Status::INVALID_PARAMETER;
    }
    events::signal_group(&efi::EVENT_GROUP_EXIT_BOOT_SERVICES);
    // A notification that allocated or freed memory changed the map behind the caller's back.
    if mem::MEMORY.with(|m| m.map.key) != key {
        crate::println!("cardea: an ExitBootServices notification changed the memory map");
    }
    tables::ST.with(|st| {
        st.boot_services = null_mut();
        st.con_in = null_mut();
        st.console_in_handle = null_mut();
        st.con_out = null_mut();
        st.console_out_handle = null_mut();
        st.std_err = null_mut();
        st.standard_error_handle = null_mut();
    });
    tables::refresh_system_table_crc();
    crate::vars::exit_boot_services();
    crate::runtime::enter_runtime();
    Status::SUCCESS
}

unsafe extern "efiapi" fn get_next_monotonic_count(count: *mut u64) -> Status {
    // SAFETY: the caller's out-parameter (abi contract).
    let Some(mut count) = (unsafe { Out::new(count) }) else {
        return Status::INVALID_PARAMETER;
    };
    count.set(crate::runtime::next_monotonic_count());
    Status::SUCCESS
}

unsafe extern "efiapi" fn stall(us: usize) -> Status {
    let end = crate::arch::micros().saturating_add(us as u64);
    loop {
        events::poll();
        let now = crate::arch::micros();
        if now >= end {
            break;
        }
        // Sleep through long stalls; spin the last stretch for precision.
        if end - now > 2000 {
            crate::arch::idle((end - now - 1000).min(10_000));
        } else {
            core::hint::spin_loop();
        }
    }
    Status::SUCCESS
}

unsafe extern "efiapi" fn set_watchdog_timer(
    _timeout: usize,
    _code: u64,
    _size: usize,
    _data: *mut u16,
) -> Status {
    // A VM has no watchdog to arm; the boot manager's 5-minute default would only ever reset a
    // guest that is merely slow.
    Status::SUCCESS
}

unsafe extern "efiapi" fn connect_controller(
    handle: Handle,
    _drivers: *mut Handle,
    _rem: *mut dp::Protocol,
    _recursive: Boolean,
) -> Status {
    // The firmware binds its own drivers when it finds the devices; there are no UEFI driver
    // images to connect.
    if handles::DB.with(|db| db.is_handle(handle)) {
        Status::SUCCESS
    } else {
        Status::INVALID_PARAMETER
    }
}

unsafe extern "efiapi" fn disconnect_controller(
    handle: Handle,
    _driver: Handle,
    _child: Handle,
) -> Status {
    if handles::DB.with(|db| db.is_handle(handle)) {
        Status::SUCCESS
    } else {
        Status::INVALID_PARAMETER
    }
}

/// The ways a protocol may be opened (UEFI 2.10 §7.3.9), one of the combinations the
/// specification lists; any other value is refused at the boundary.
#[derive(Clone, Copy, PartialEq, Eq)]
enum OpenAttributes {
    ByHandleProtocol,
    GetProtocol,
    TestProtocol,
    ByChildController,
    ByDriver,
    ByDriverExclusive,
    Exclusive,
}

impl OpenAttributes {
    fn parse(attributes: u32) -> Option<Self> {
        Some(match attributes {
            efi::OPEN_PROTOCOL_BY_HANDLE_PROTOCOL => Self::ByHandleProtocol,
            efi::OPEN_PROTOCOL_GET_PROTOCOL => Self::GetProtocol,
            efi::OPEN_PROTOCOL_TEST_PROTOCOL => Self::TestProtocol,
            efi::OPEN_PROTOCOL_BY_CHILD_CONTROLLER => Self::ByChildController,
            efi::OPEN_PROTOCOL_BY_DRIVER => Self::ByDriver,
            a if a == efi::OPEN_PROTOCOL_BY_DRIVER | efi::OPEN_PROTOCOL_EXCLUSIVE => {
                Self::ByDriverExclusive
            }
            efi::OPEN_PROTOCOL_EXCLUSIVE => Self::Exclusive,
            _ => return None,
        })
    }

    /// Whether the open names an agent that must be a handle.
    fn needs_agent(self) -> bool {
        matches!(
            self,
            Self::ByChildController | Self::ByDriver | Self::ByDriverExclusive | Self::Exclusive
        )
    }

    /// Whether the open names a controller that must be a handle.
    fn needs_controller(self) -> bool {
        matches!(
            self,
            Self::ByChildController | Self::ByDriver | Self::ByDriverExclusive
        )
    }

    /// Whether the open keeps others out (BY_DRIVER or EXCLUSIVE).
    fn exclusive(self) -> bool {
        matches!(
            self,
            Self::ByDriver | Self::ByDriverExclusive | Self::Exclusive
        )
    }
}

pub unsafe extern "efiapi" fn open_protocol(
    handle: Handle,
    guid: *mut Guid,
    iface: *mut *mut c_void,
    agent: Handle,
    controller: Handle,
    attributes: u32,
) -> Status {
    // SAFETY: the caller's GUID (abi contract).
    let Some(guid) = (unsafe { abi::read(guid) }) else {
        return Status::INVALID_PARAMETER;
    };
    let Some(how) = OpenAttributes::parse(attributes) else {
        return Status::INVALID_PARAMETER;
    };
    // TEST_PROTOCOL neither needs nor writes the interface.
    // SAFETY: the caller's out-parameter (abi contract).
    let iface = (how != OpenAttributes::TestProtocol)
        .then(|| unsafe { Out::new(iface) })
        .flatten();
    if how != OpenAttributes::TestProtocol && iface.is_none() {
        return Status::INVALID_PARAMETER;
    }
    let r = handles::DB.with(|db| {
        // The agent and controller an open names must be handles (edk2's CoreValidateHandle
        // on each; §7.3.9 asks for a valid EFI_HANDLE, not an image), and a child controller
        // is never its own parent.
        if (how.needs_agent() && !db.is_handle(agent))
            || (how.needs_controller() && !db.is_handle(controller))
            || (how == OpenAttributes::ByChildController && controller == handle)
        {
            return Err(Status::INVALID_PARAMETER);
        }
        let entry = db.find_mut(handle).ok_or(Status::INVALID_PARAMETER)?;
        let i = entry
            .protocols
            .iter_mut()
            .find(|i| i.guid == guid)
            .ok_or(Status::UNSUPPORTED)?;
        let exclusive = efi::OPEN_PROTOCOL_BY_DRIVER | efi::OPEN_PROTOCOL_EXCLUSIVE;
        if how.exclusive()
            && let Some(o) = i.opens.iter().find(|o| o.attributes & exclusive != 0)
        {
            return Err(if o.agent == agent {
                Status::ALREADY_STARTED
            } else {
                Status::ACCESS_DENIED
            });
        }
        if how != OpenAttributes::TestProtocol {
            match i.opens.iter_mut().find(|o| {
                o.agent == agent && o.controller == controller && o.attributes == attributes
            }) {
                Some(o) => o.count += 1,
                None => handles::push(
                    &mut i.opens,
                    handles::Open {
                        agent,
                        controller,
                        attributes,
                        count: 1,
                    },
                )
                .map_err(Status::from)?,
            }
        }
        Ok(i.ptr)
    });
    let (p, s) = match r {
        Ok(p) => (p, Status::SUCCESS),
        Err(s) => (null_mut(), s),
    };
    if let Some(mut iface) = iface {
        iface.set(p);
    }
    s
}

unsafe extern "efiapi" fn close_protocol(
    handle: Handle,
    guid: *mut Guid,
    agent: Handle,
    controller: Handle,
) -> Status {
    // SAFETY: the caller's GUID (abi contract).
    let Some(guid) = (unsafe { abi::read(guid) }) else {
        return Status::INVALID_PARAMETER;
    };
    handles::DB.with(|db| {
        if !db.is_handle(agent) || !(controller.is_null() || db.is_handle(controller)) {
            return Status::INVALID_PARAMETER;
        }
        let Some(entry) = db.find_mut(handle) else {
            return Status::INVALID_PARAMETER;
        };
        let Some(i) = entry.protocols.iter_mut().find(|i| i.guid == guid) else {
            return Status::NOT_FOUND;
        };
        let before = i.opens.len();
        i.opens
            .retain(|o| !(o.agent == agent && o.controller == controller));
        if i.opens.len() == before {
            Status::NOT_FOUND
        } else {
            Status::SUCCESS
        }
    })
}

unsafe extern "efiapi" fn open_protocol_information(
    handle: Handle,
    guid: *mut Guid,
    buf: *mut *mut efi::OpenProtocolInformationEntry,
    count: *mut usize,
) -> Status {
    // SAFETY: the caller's GUID and out-parameters (abi contract).
    let (Some(guid), Some(mut buf), Some(mut count)) = (
        unsafe { abi::read(guid) },
        unsafe { Out::new(buf) },
        unsafe { Out::new(count) },
    ) else {
        return Status::INVALID_PARAMETER;
    };
    let opens: Result<Vec<efi::OpenProtocolInformationEntry>, Status> = handles::DB.with(|db| {
        let entry = db.find(handle).ok_or(Status::INVALID_PARAMETER)?;
        let i = entry
            .protocols
            .iter()
            .find(|i| i.guid == guid)
            .ok_or(Status::NOT_FOUND)?;
        let mut out = Vec::new();
        out.try_reserve_exact(i.opens.len())
            .map_err(|_| Status::OUT_OF_RESOURCES)?;
        out.extend(i.opens.iter().map(|o| efi::OpenProtocolInformationEntry {
            agent_handle: o.agent,
            controller_handle: o.controller,
            attributes: o.attributes,
            open_count: o.count,
        }));
        Ok(out)
    });
    let opens = match opens {
        Ok(o) => o,
        Err(s) => return s,
    };
    let Ok(p) = abi::pool_copy(&opens) else {
        return Status::OUT_OF_RESOURCES;
    };
    buf.set(p);
    count.set(opens.len());
    Status::SUCCESS
}

unsafe extern "efiapi" fn protocols_per_handle(
    handle: Handle,
    buf: *mut *mut *mut Guid,
    count: *mut usize,
) -> Status {
    // SAFETY: the caller's out-parameters (abi contract).
    let (Some(mut buf), Some(mut count)) = (unsafe { Out::new(buf) }, unsafe { Out::new(count) })
    else {
        return Status::INVALID_PARAMETER;
    };
    let guids: Result<Vec<Guid>, Status> = handles::DB.with(|db| {
        let e = db.find(handle).ok_or(Status::INVALID_PARAMETER)?;
        let mut out = Vec::new();
        out.try_reserve_exact(e.protocols.len())
            .map_err(|_| Status::OUT_OF_RESOURCES)?;
        out.extend(e.protocols.iter().map(|i| i.guid));
        Ok(out)
    });
    let guids = match guids {
        Ok(g) => g,
        Err(s) => return s,
    };
    // An array of pointers to GUIDs; the GUIDs are copied after the array in the same
    // allocation, which the caller frees with one FreePool.
    let n = guids.len();
    let ptr_size = core::mem::size_of::<*mut Guid>();
    let guid_size = core::mem::size_of::<Guid>();
    let filled = abi::pool_bytes(n * (ptr_size + guid_size), |bytes, base| {
        let (ptrs, store) = bytes.split_at_mut(n * ptr_size);
        for (k, g) in guids.iter().enumerate() {
            store[k * guid_size..][..guid_size].copy_from_slice(g.as_bytes());
            let at = base + n * ptr_size + k * guid_size;
            ptrs[k * ptr_size..][..ptr_size].copy_from_slice(&at.to_ne_bytes());
        }
    });
    let Ok(p) = filled else {
        return Status::OUT_OF_RESOURCES;
    };
    buf.set(p as *mut *mut Guid);
    count.set(n);
    Status::SUCCESS
}

unsafe extern "efiapi" fn locate_protocol(
    guid: *mut Guid,
    key: *mut c_void,
    iface: *mut *mut c_void,
) -> Status {
    // SAFETY: the caller's GUID and out-parameter (abi contract).
    let (Some(guid), Some(mut iface)) = (unsafe { abi::read(guid) }, unsafe { Out::new(iface) })
    else {
        return Status::INVALID_PARAMETER;
    };
    let found = if key.is_null() {
        handles::DB.with(|db| {
            db.handles
                .iter()
                .find_map(|e| e.protocols.iter().find(|i| i.guid == guid).map(|i| i.ptr))
        })
    } else {
        match locate(efi::BY_REGISTER_NOTIFY, Some(guid), key) {
            Ok(l) => handles::interface(l[0], &guid),
            Err(_) => None,
        }
    };
    match found {
        Some(p) => {
            iface.set(p);
            Status::SUCCESS
        }
        None => {
            iface.set(null_mut());
            Status::NOT_FOUND
        }
    }
}

/// InstallMultipleProtocolInterfaces is variadic: (GUID*, interface*) pairs ending with a null
/// GUID. Under AAPCS64 (not Apple's variant) variadic arguments are passed exactly like named
/// ones, so a fixed signature with enough parameters reads them: the first seven in registers,
/// the rest from the caller's stack, stopping at the terminator. The slots past the terminator
/// are the caller's own frame, read and ignored.
type Pairs = [*mut c_void; 31];

#[allow(clippy::too_many_arguments)]
unsafe extern "efiapi" fn install_multiple_protocol_interfaces(
    handle: *mut Handle,
    a0: *mut c_void,
    a1: *mut c_void,
    a2: *mut c_void,
    a3: *mut c_void,
    a4: *mut c_void,
    a5: *mut c_void,
    a6: *mut c_void,
    a7: *mut c_void,
    a8: *mut c_void,
    a9: *mut c_void,
    a10: *mut c_void,
    a11: *mut c_void,
    a12: *mut c_void,
    a13: *mut c_void,
    a14: *mut c_void,
    a15: *mut c_void,
    a16: *mut c_void,
    a17: *mut c_void,
    a18: *mut c_void,
    a19: *mut c_void,
    a20: *mut c_void,
    a21: *mut c_void,
    a22: *mut c_void,
    a23: *mut c_void,
    a24: *mut c_void,
    a25: *mut c_void,
    a26: *mut c_void,
    a27: *mut c_void,
    a28: *mut c_void,
    a29: *mut c_void,
    a30: *mut c_void,
) -> Status {
    let args: Pairs = [
        a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15, a16, a17, a18, a19,
        a20, a21, a22, a23, a24, a25, a26, a27, a28, a29, a30,
    ];
    // SAFETY: the caller's in/out handle (abi contract).
    let Some(mut handle) = (unsafe { InOut::new(handle) }) else {
        return Status::INVALID_PARAMETER;
    };
    let pairs = collect_pairs(&args);
    // A device path being installed must not already belong to another handle.
    for &(g, p) in &pairs {
        if g == dp::PROTOCOL_GUID {
            // SAFETY: the caller's device path interface, ended by an end node (abi contract).
            let path = unsafe { crate::abi::device_path(p as *const dp::Protocol) };
            if let Some((_, n)) = locate_device_path_in(&dp::PROTOCOL_GUID, path)
                && n + 4 == path.len()
            {
                return Status::ALREADY_STARTED;
            }
        }
    }
    let mut h = handle.get();
    let fresh = h.is_null();
    let mut done: Vec<(Guid, *mut c_void)> = Vec::new();
    for &(g, p) in &pairs {
        let installed = handles::install(&mut h, g, p)
            .map_err(Status::from)
            .and_then(|evs| {
                handles::push(&mut done, (g, p)).map_err(Status::from)?;
                Ok(evs)
            });
        match installed {
            Ok(evs) => signal_all(evs),
            Err(s) => {
                for (g, p) in done {
                    let _ = handles::uninstall(h, &g, p);
                }
                if fresh {
                    handle.set(null_mut());
                }
                return s;
            }
        }
    }
    handle.set(h);
    Status::SUCCESS
}

#[allow(clippy::too_many_arguments)]
unsafe extern "efiapi" fn uninstall_multiple_protocol_interfaces(
    handle: Handle,
    a0: *mut c_void,
    a1: *mut c_void,
    a2: *mut c_void,
    a3: *mut c_void,
    a4: *mut c_void,
    a5: *mut c_void,
    a6: *mut c_void,
    a7: *mut c_void,
    a8: *mut c_void,
    a9: *mut c_void,
    a10: *mut c_void,
    a11: *mut c_void,
    a12: *mut c_void,
    a13: *mut c_void,
    a14: *mut c_void,
    a15: *mut c_void,
    a16: *mut c_void,
    a17: *mut c_void,
    a18: *mut c_void,
    a19: *mut c_void,
    a20: *mut c_void,
    a21: *mut c_void,
    a22: *mut c_void,
    a23: *mut c_void,
    a24: *mut c_void,
    a25: *mut c_void,
    a26: *mut c_void,
    a27: *mut c_void,
    a28: *mut c_void,
    a29: *mut c_void,
    a30: *mut c_void,
) -> Status {
    let args: Pairs = [
        a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15, a16, a17, a18, a19,
        a20, a21, a22, a23, a24, a25, a26, a27, a28, a29, a30,
    ];
    let pairs = collect_pairs(&args);
    let mut removed: Vec<(Guid, *mut c_void)> = Vec::new();
    for &(g, p) in &pairs {
        if handles::uninstall(handle, &g, p).is_err()
            || handles::push(&mut removed, (g, p)).is_err()
        {
            let mut h = handle;
            for (g, p) in removed {
                let _ = handles::install(&mut h, g, p);
            }
            return Status::INVALID_PARAMETER;
        }
    }
    Status::SUCCESS
}

fn collect_pairs(args: &Pairs) -> Vec<(Guid, *mut c_void)> {
    let mut out = Vec::new();
    for pair in args.chunks(2) {
        if pair.len() < 2 || pair[0].is_null() {
            break;
        }
        // SAFETY: a non-null GUID pointer of the caller's (abi contract).
        let Some(guid) = (unsafe { abi::read(pair[0] as *const Guid) }) else {
            break;
        };
        if handles::push(&mut out, (guid, pair[1])).is_err() {
            break;
        }
    }
    out
}

unsafe extern "efiapi" fn calculate_crc32(data: *mut c_void, size: usize, crc: *mut u32) -> Status {
    // SAFETY: the caller's `size` bytes and out-parameter (abi contract).
    let (Some(data), Some(mut crc), false) = (
        unsafe { abi::slice(data as *const u8, size) },
        unsafe { Out::new(crc) },
        size == 0,
    ) else {
        return Status::INVALID_PARAMETER;
    };
    crc.set(crate::crc32(data));
    Status::SUCCESS
}

unsafe extern "efiapi" fn copy_mem(dst: *mut c_void, src: *mut c_void, len: usize) {
    // SAFETY: the caller's word that both span `len` bytes; `copy` allows the overlap CopyMem
    // must handle (UEFI 2.10 §7.5.3).
    unsafe { core::ptr::copy(src as *const u8, dst as *mut u8, len) };
}

unsafe extern "efiapi" fn set_mem(dst: *mut c_void, len: usize, value: u8) {
    // SAFETY: the caller's word that `dst` spans `len` writable bytes.
    unsafe { core::ptr::write_bytes(dst as *mut u8, value, len) };
}

/// The boot services table: the OS and the images keep its address.
pub static BOOT_SERVICES: Global<efi::BootServices> = Global::new(efi::BootServices {
    hdr: efi::TableHeader {
        signature: efi::BOOT_SERVICES_SIGNATURE,
        revision: efi::SYSTEM_TABLE_REVISION_2_70,
        header_size: core::mem::size_of::<efi::BootServices>() as u32,
        crc32: 0,
        reserved: 0,
    },
    raise_tpl,
    restore_tpl,
    allocate_pages,
    free_pages,
    get_memory_map,
    allocate_pool,
    free_pool,
    create_event,
    set_timer,
    wait_for_event,
    signal_event,
    close_event,
    check_event,
    install_protocol_interface,
    reinstall_protocol_interface,
    uninstall_protocol_interface,
    handle_protocol,
    reserved: null_mut(),
    register_protocol_notify,
    locate_handle,
    locate_device_path,
    install_configuration_table,
    load_image: image::load_image,
    start_image: image::start_image,
    exit: image::exit,
    unload_image: image::unload_image,
    exit_boot_services,
    get_next_monotonic_count,
    stall,
    set_watchdog_timer,
    connect_controller,
    disconnect_controller,
    open_protocol,
    close_protocol,
    open_protocol_information,
    protocols_per_handle,
    locate_handle_buffer,
    locate_protocol,
    // SAFETY: the table's field is declared with a three-argument prototype because the real
    // one is variadic; see `install_multiple_protocol_interfaces`.
    install_multiple_protocol_interfaces: unsafe {
        core::mem::transmute::<*const (), efi::BootInstallMultipleProtocolInterfaces>(
            install_multiple_protocol_interfaces as *const (),
        )
    },
    // SAFETY: as for the field above.
    uninstall_multiple_protocol_interfaces: unsafe {
        core::mem::transmute::<*const (), efi::BootUninstallMultipleProtocolInterfaces>(
            uninstall_multiple_protocol_interfaces as *const (),
        )
    },
    calculate_crc32,
    copy_mem,
    set_mem,
    create_event_ex,
});

pub fn init() {
    BOOT_SERVICES.with(|bs| tables::stamp_crc(bs, |bs| &mut bs.hdr));
    tables::ST.with(|st| {
        st.boot_services = BOOT_SERVICES.as_ptr();
        st.firmware_vendor = tables::VENDOR.as_ptr() as *mut u16;
    });
    tables::refresh_system_table_crc();
}
