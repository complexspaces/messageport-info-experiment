#![warn(clippy::as_conversions, clippy::undocumented_unsafe_blocks)]

use mach2::message::{
    MACH_MSG_TRAILER_FORMAT_0, audit_token_t, mach_msg_audit_trailer_t, mach_msg_trailer_t,
};
use objc2_core_foundation::{
    CFAllocator, CFData, CFDictionary, CFMessagePort, CFMessagePortContext, CFRetained, CFRunLoop,
    CFString, CFURL, kCFRunLoopDefaultMode,
};
use objc2_security::{SecCSFlags, SecCode, kSecGuestAttributeAudit};
use std::{
    ffi::c_void,
    mem::MaybeUninit,
    ptr::{self, NonNull},
    sync::atomic::{self, AtomicBool},
};

const SERVICE_NAME: &str = "1P_TESTING_PORT_SEND_RECEIVE";
const TEST_MSG_ID: i32 = 99;

fn main() {
    let is_child = std::env::args().any(|arg| arg == "--child");

    let name = if is_child { "Client" } else { "Server" };
    println!("[{name}] Starting...");

    if !is_child {
        let on_exit: &'static AtomicBool = Box::leak(Box::new(AtomicBool::new(false)));

        let _listener = std::thread::spawn(move || {
            run_server(on_exit);
        });

        #[expect(clippy::zombie_processes)]
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--child")
            .spawn()
            .unwrap();

        while !on_exit.load(atomic::Ordering::Relaxed) {
            std::thread::sleep(std::time::Duration::from_millis(500));
        }

        child.kill().unwrap();
    } else {
        send_message();
        std::thread::sleep(std::time::Duration::from_secs(10));
    }
}

fn send_message() {
    let client = CFMessagePort::new_remote(None, Some(&CFString::from_static_str(SERVICE_NAME)))
        .expect("failed to connect to server");

    let data = CFData::from_static_bytes(b"Hello server!");

    println!("[Client] Sending message...");

    let mut response = ptr::null();
    // SAFETY: `return_data` is writable and the correct type.
    let ret = unsafe {
        client.send_request(
            TEST_MSG_ID,
            Some(&data),
            10.0,
            10.0,
            kCFRunLoopDefaultMode,
            &mut response,
        )
    };
    assert_eq!(ret, 0);

    // SAFETY: We checked that the call succeeded, so the pre-retained `CFData` was written by the system.
    let response = unsafe { CFRetained::from_raw(NonNull::new_unchecked(response.cast_mut())) };

    // SAFETY: The system never mutates the `CFData` it shows us.
    println!("[Client] The server told us: '{}'", unsafe {
        core::str::from_utf8(response.as_bytes_unchecked()).unwrap_or("invalid string data")
    })
}

type CFMessagePortCallBackEx = unsafe extern "C-unwind" fn(
    port: *mut CFMessagePort,
    msgid: i32,
    data: *const CFData,
    info: *mut c_void,
    trailer: *mut c_void,
    // NB: This is always hardcoded to `0`.
    trailer_size: usize,
) -> Option<CFRetained<CFData>>;

unsafe extern "C-unwind" {
    // NB: This is Apple private API. If we need to remove it, we can drop down to
    // `CFMachPort` instead and write more code manually.
    #[link_name = "_CFMessagePortCreateLocalEx"]
    fn CFMessagePortCreateLocalEx(
        allocator: Option<&CFAllocator>,
        name: &CFString,
        perPID: bool,
        unused: usize,
        calloutEx: Option<CFMessagePortCallBackEx>,
        context: *mut CFMessagePortContext,
        shouldFreeInfo: *mut bool,
    ) -> Option<CFRetained<CFMessagePort>>;
}

fn run_server(on_exit: &'static AtomicBool) {
    // https://developer.apple.com/documentation/corefoundation/cfmessageportcontext?language=objc
    let mut port_context = CFMessagePortContext {
        // Must be 0.
        version: 0,
        info: ptr::from_ref(on_exit).cast::<c_void>().cast_mut(),
        retain: None,
        release: None,
        copyDescription: None,
    };

    println!("[Server] Starting listener...");

    // SAFETY: `port_context` is a valid pointer and NULL is valid for
    // `shouldFreeInfo` because we don't want any freeing to occur.
    let listener_port = unsafe {
        CFMessagePortCreateLocalEx(
            None,
            &CFString::from_static_str(SERVICE_NAME),
            false,
            0,
            Some(receive_callout),
            &mut port_context,
            ptr::null_mut(),
        )
        .expect("failed to create server")
    };

    let run_source = CFMessagePort::new_run_loop_source(None, Some(&listener_port), 0).unwrap();
    let current_thread_loop = CFRunLoop::current().unwrap();
    // SAFETY: We are only referencing a valid, system-defined static.
    unsafe { current_thread_loop.add_source(Some(&run_source), kCFRunLoopDefaultMode) };

    println!("[Server] Waiting for messages...");

    CFRunLoop::run();
}

unsafe extern "C-unwind" fn receive_callout(
    _local: *mut CFMessagePort,
    msgid: i32,
    data: *const CFData,
    info: *mut c_void,
    trailer: *mut c_void,
    _trailer_size: usize,
) -> Option<CFRetained<CFData>> {
    // The size is known at compile-time to fit within `u32`.
    #[expect(clippy::as_conversions)]
    const AUDIT_TRAILER_SIZE: u32 = size_of::<mach_msg_audit_trailer_t>() as u32;

    // SAFETY: We always set this to a valid pointer and the type matches the server creation code.
    let on_exit = unsafe { &*info.cast::<AtomicBool>() };

    let data = NonNull::new(data.cast_mut())?;
    // SAFETY: The system always passes us a valid pre-retained `CFData`.
    let data = unsafe { CFRetained::retain(data) };

    // SAFETY: The system never mutates the `CFData` it shows us.
    println!("[Server] Received data from sender: '{}'", unsafe {
        core::str::from_utf8(data.as_bytes_unchecked()).unwrap_or("invalid string data")
    });

    assert_eq!(msgid, TEST_MSG_ID);

    println!("[Server] Attempting to find sender identity...");

    let trailer = NonNull::new(trailer)?;
    // SAFETY: There is always a minimal trailer on all mach messages and the system gave us
    // a valid pointer to it.
    let base_trailer = unsafe { trailer.cast::<mach_msg_trailer_t>().as_ref() };
    if base_trailer.msgh_trailer_type != MACH_MSG_TRAILER_FORMAT_0
        || base_trailer.msgh_trailer_size < AUDIT_TRAILER_SIZE
    {
        println!("invalid message trailer");
        return None;
    }

    // SAFETY: We validated that the mach trailer was large enough to contain an audit token.
    let audit_trailer = unsafe { trailer.cast::<mach_msg_audit_trailer_t>().as_ref() };

    let audit_token_ptr = ptr::from_ref(&audit_trailer.msgh_audit).cast::<u8>();
    // SAFETY: `audit_token_ptr` was created from a valid reference and is valid to read as bytes.
    let audit_token_contents = unsafe {
        CFData::from_bytes(core::slice::from_raw_parts(
            audit_token_ptr,
            size_of::<audit_token_t>(),
        ))
    };

    let attributes = CFDictionary::from_slices(
        // SAFETY: We are only referencing a valid, system-defined static.
        &[unsafe { kSecGuestAttributeAudit }],
        &[&*audit_token_contents],
    );

    let mut sender = MaybeUninit::uninit();
    // SAFETY: `sender` is valid to write and the correct type.
    let ret = unsafe {
        SecCode::copy_guest_with_attributes(
            None,
            Some(attributes.as_opaque()),
            SecCSFlags::DefaultFlags,
            NonNull::from(&mut sender).cast(),
        )
    };
    if ret != objc2_security::errSecSuccess {
        println!("Failed to find guest info");
        return None;
    }

    // SAFETY: We checked that the call succeeded, so the `SecCode` is now initialized.
    let sender: CFRetained<SecCode> = unsafe { CFRetained::from_raw(sender.assume_init()) };

    let mut static_code = MaybeUninit::uninit();
    // SAFETY: `static_code` is valid to write and the correct type.
    let ret = unsafe {
        sender.copy_static_code(
            SecCSFlags::DefaultFlags,
            NonNull::from(&mut static_code).cast(),
        )
    };
    if ret != objc2_security::errSecSuccess {
        println!("Failed to find guest info");
        return None;
    }

    // SAFETY: We checked that the call succeeded, so the `SecStaticCode` is now initialized.
    let static_code = unsafe { CFRetained::from_raw(static_code.assume_init()) };

    let mut path = MaybeUninit::uninit();
    // SAFETY: `path` is valid to write and the correct type.
    unsafe {
        SecCode::copy_path(
            &static_code,
            SecCSFlags::DefaultFlags,
            NonNull::from(&mut path).cast(),
        )
    };
    // SAFETY: This can never fail.
    let path: CFRetained<CFURL> = unsafe { CFRetained::from_raw(path.assume_init()) };

    println!(
        "[Server] Got sender information: {:?}",
        path.to_file_path().unwrap()
    );

    on_exit.store(true, atomic::Ordering::Relaxed);

    Some(CFData::from_static_bytes(b"Hello to you too, client"))
}
