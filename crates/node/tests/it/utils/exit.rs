/// Makes the test process skip the C++ static destructors registered so far when it exits.
///
/// They destroy RocksDB's global mutexes while node threads still run, and a thread that locks one
/// after that aborts the process. Does nothing under `cargo llvm-cov`, because LLVM writes the
/// coverage data in an exit handler too. Limited to glibc, because other platforms don't tell an
/// exit handler which status to exit with.
pub(crate) fn skip_static_destructors() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        unsafe extern "C" {
            fn on_exit(
                handler: extern "C" fn(std::ffi::c_int, *mut std::ffi::c_void),
                arg: *mut std::ffi::c_void,
            ) -> std::ffi::c_int;
            fn _exit(status: std::ffi::c_int) -> !;
        }

        extern "C" fn end_process(status: std::ffi::c_int, _arg: *mut std::ffi::c_void) {
            // SAFETY: `_exit` has no preconditions.
            unsafe { _exit(status) }
        }

        if std::env::var_os("LLVM_PROFILE_FILE").is_some() {
            return;
        }

        // SAFETY: `end_process` ignores its argument and can run at any time.
        assert_eq!(unsafe { on_exit(end_process, std::ptr::null_mut()) }, 0);
    }
}
