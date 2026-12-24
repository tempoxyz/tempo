/// Makes the test process end without running C++ static destructors.
///
/// They destroy RocksDB's global mutexes while node threads still run, and a thread that locks one
/// after that aborts the process. Limited to glibc, because other platforms don't tell an exit
/// handler which status to exit with.
pub(crate) fn skip_static_destructors() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        use std::ffi::{c_int, c_void};

        unsafe extern "C" {
            fn on_exit(handler: extern "C" fn(c_int, *mut c_void), arg: *mut c_void) -> c_int;
            fn _exit(status: c_int) -> !;
        }

        extern "C" fn end_process(status: c_int, _arg: *mut c_void) {
            // SAFETY: `_exit` has no preconditions.
            unsafe { _exit(status) }
        }

        // SAFETY: `end_process` ignores its argument and can run at any time.
        assert_eq!(unsafe { on_exit(end_process, std::ptr::null_mut()) }, 0);
    }
}
