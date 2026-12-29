//! Pure-Rust Linux OS sandbox applied inside `hostnavik-worker` before any
//! untrusted page JavaScript executes:
//! 1. PR_SET_PDEATHSIG(SIGKILL) — 0 orphans if broker dies
//! 2. Unprivileged CLONE_NEWUSER | CLONE_NEWNET — empty network namespace (no external interfaces)
//! 3. setrlimit (RLIMIT_CPU, RLIMIT_DATA, RLIMIT_FSIZE, RLIMIT_NOFILE, RLIMIT_NPROC)
//! 4. PR_SET_NO_NEW_PRIVS
//! 5. Landlock LSM ABI probe & strict zero-FS ruleset (fail-closed if strict_landlock=true and unavailable)
//! 6. seccomp-bpf syscall filter (blocks execve, ptrace, mount, connect, bind, listen, accept, open/openat/openat2/creat)

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RlimitSnapshot {
    pub cpu_cur: u64,
    pub cpu_max: u64,
    pub data_cur_bytes: u64,
    pub data_max_bytes: u64,
    pub nofile_cur: u64,
    pub nofile_max: u64,
    pub fsize_cur: u64,
    pub fsize_max: u64,
    pub nproc_cur: u64,
    pub nproc_max: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SandboxReport {
    pub pdeathsig: bool,
    pub netns: bool,
    pub rlimits: bool,
    pub rlimit_values: RlimitSnapshot,
    pub no_new_privs: bool,
    pub landlock: bool,
    pub landlock_abi: i32,
    pub landlock_status: String,
    pub seccomp: bool,
    pub fs_denied: bool,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Copy)]
pub struct SandboxOptions {
    pub cpu_secs: u64,
    pub data_limit_mb: u64,
    pub nofile_limit: u64,
    pub nproc_limit: u64,
    pub strict: bool,
    /// When true, Landlock unavailability (ENOSYS/EOPNOTSUPP) fails closed instead of falling back to seccomp-only FS denial.
    pub require_landlock: bool,
}

impl Default for SandboxOptions {
    fn default() -> Self {
        Self {
            cpu_secs: 5,
            data_limit_mb: 512,
            nofile_limit: 64,
            nproc_limit: 64,
            strict: true,
            require_landlock: true,
        }
    }
}

#[cfg(target_os = "linux")]
pub fn probe_landlock_abi() -> Result<i32, i32> {
    const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
    const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
    let rc = unsafe {
        libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            std::ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if rc >= 0 {
        Ok(rc as i32)
    } else {
        let err = std::io::Error::last_os_error().raw_os_error().unwrap_or(-1);
        Err(err)
    }
}

#[cfg(target_os = "linux")]
pub fn apply_worker_sandbox(opts: SandboxOptions) -> Result<SandboxReport, String> {
    let mut report = SandboxReport::default();

    // 1. PDEATHSIG: die immediately if broker dies
    unsafe {
        if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) == 0 {
            report.pdeathsig = true;
        } else {
            report.warnings.push("pdeathsig failed".into());
        }
    }

    // 2. Unprivileged User + Network namespace isolation (empty netns, zero external routes)
    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let unshare_rc = unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET) };
    if unshare_rc == 0 {
        let _ = std::fs::write("/proc/self/setgroups", "deny");
        let _ = std::fs::write("/proc/self/uid_map", format!("0 {uid} 1\n"));
        let _ = std::fs::write("/proc/self/gid_map", format!("0 {gid} 1\n"));
        report.netns = true;
    } else if opts.strict {
        return Err("sandbox fail-closed: CLONE_NEWUSER|CLONE_NEWNET unshare failed".into());
    } else {
        report.warnings.push("unshare netns unavailable".into());
    }

    // 3. Resource limits (CPU, DATA, FSIZE, NOFILE, NPROC)
    let cpu_cur = opts.cpu_secs.max(1);
    let cpu_max = cpu_cur + 1;
    let data_bytes = opts.data_limit_mb.max(64) * 1024 * 1024;
    let nofile = opts.nofile_limit.max(16);
    let nproc = opts.nproc_limit.max(16);

    let cpu_lim = libc::rlimit { rlim_cur: cpu_cur, rlim_max: cpu_max };
    let data_lim = libc::rlimit { rlim_cur: data_bytes, rlim_max: data_bytes };
    let fsize_lim = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    let nofile_lim = libc::rlimit { rlim_cur: nofile, rlim_max: nofile };
    let nproc_lim = libc::rlimit { rlim_cur: nproc, rlim_max: nproc };

    unsafe {
        let ok_cpu = libc::setrlimit(libc::RLIMIT_CPU, &cpu_lim) == 0;
        let ok_data = libc::setrlimit(libc::RLIMIT_DATA, &data_lim) == 0;
        let ok_fsize = libc::setrlimit(libc::RLIMIT_FSIZE, &fsize_lim) == 0;
        let ok_nofile = libc::setrlimit(libc::RLIMIT_NOFILE, &nofile_lim) == 0;
        let ok_nproc = libc::setrlimit(libc::RLIMIT_NPROC, &nproc_lim) == 0;
        report.rlimits = ok_cpu && ok_data && ok_fsize && ok_nofile;
        if !ok_nproc {
            report.warnings.push("RLIMIT_NPROC capped below current user procs".into());
        }
        report.rlimit_values = read_rlimits();
    }

    // 4. NO_NEW_PRIVS (required for unprivileged seccomp and Landlock)
    unsafe {
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0 {
            report.no_new_privs = true;
        } else if opts.strict {
            return Err("sandbox fail-closed: PR_SET_NO_NEW_PRIVS failed".into());
        }
    }

    // 5. Landlock LSM: probe ABI and apply zero-FS ruleset. Fail closed if required and unavailable!
    match probe_landlock_abi() {
        Ok(abi) => {
            report.landlock_abi = abi;
            if apply_landlock_deny_all() {
                report.landlock = true;
                report.fs_denied = true;
                report.landlock_status = format!("landlock active (ABI v{abi}, zero-FS ruleset enforced)");
            } else {
                report.landlock_status = format!("landlock ABI v{abi} present but restrict_self failed");
                if opts.require_landlock {
                    return Err(format!("sandbox fail-closed: {}", report.landlock_status));
                }
            }
        }
        Err(errno) => {
            report.landlock_abi = -1;
            report.landlock_status = format!(
                "landlock unavailable on kernel (errno={errno}: {})",
                std::io::Error::from_raw_os_error(errno)
            );
            if opts.require_landlock {
                return Err(format!("sandbox fail-closed: {}", report.landlock_status));
            }
            report.warnings.push(report.landlock_status.clone());
        }
    }

    // 6. seccomp-bpf: block execve, ptrace, mount, connect, bind, listen, accept, AND open/openat/openat2/creat (EPERM)
    report.seccomp = apply_seccomp_bpf(true);
    if report.seccomp {
        report.fs_denied = true;
    } else if opts.strict {
        return Err("sandbox fail-closed: seccomp-bpf filter install failed".into());
    }

    Ok(report)
}

#[cfg(target_os = "linux")]
fn read_rlimits() -> RlimitSnapshot {
    let get = |res: libc::__rlimit_resource_t| -> (u64, u64) {
        let mut rl = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
        unsafe {
            if libc::getrlimit(res, &mut rl) == 0 {
                (rl.rlim_cur, rl.rlim_max)
            } else {
                (0, 0)
            }
        }
    };
    let (cpu_cur, cpu_max) = get(libc::RLIMIT_CPU);
    let (data_cur_bytes, data_max_bytes) = get(libc::RLIMIT_DATA);
    let (nofile_cur, nofile_max) = get(libc::RLIMIT_NOFILE);
    let (fsize_cur, fsize_max) = get(libc::RLIMIT_FSIZE);
    let (nproc_cur, nproc_max) = get(libc::RLIMIT_NPROC);
    RlimitSnapshot {
        cpu_cur,
        cpu_max,
        data_cur_bytes,
        data_max_bytes,
        nofile_cur,
        nofile_max,
        fsize_cur,
        fsize_max,
        nproc_cur,
        nproc_max,
    }
}

#[cfg(target_os = "windows")]
pub fn apply_worker_sandbox(opts: SandboxOptions) -> Result<SandboxReport, String> {
    // Pure-Rust Win32 Job Object confinement: enforces per-process memory cap and
    // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE (0 orphan workers if broker exits).
    type Handle = *mut std::ffi::c_void;
    const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: u32 = 9;
    const JOB_OBJECT_LIMIT_PROCESS_MEMORY: u32 = 0x0000_0100;
    const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x0000_2000;
    const JOB_OBJECT_LIMIT_ACTIVE_PROCESS: u32 = 0x0000_0008;

    #[repr(C)]
    #[derive(Default)]
    struct IoCounters {
        read_op: u64, write_op: u64, other_op: u64,
        read_bytes: u64, write_bytes: u64, other_bytes: u64,
    }
    #[repr(C)]
    #[derive(Default)]
    struct JobObjectBasicLimitInformation {
        per_process_user_time_limit: i64,
        per_job_user_time_limit: i64,
        limit_flags: u32,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }
    #[repr(C)]
    #[derive(Default)]
    struct JobObjectExtendedLimitInformation {
        basic_limit_information: JobObjectBasicLimitInformation,
        io_info: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory_used: usize,
        peak_job_memory_used: usize,
    }

    extern "system" {
        fn CreateJobObjectW(attrs: *const std::ffi::c_void, name: *const u16) -> Handle;
        fn SetInformationJobObject(job: Handle, class: u32, info: *const std::ffi::c_void, len: u32) -> i32;
        fn AssignProcessToJobObject(job: Handle, process: Handle) -> i32;
        fn GetCurrentProcess() -> Handle;
    }

    let mut report = SandboxReport {
        landlock_abi: -1,
        landlock_status: "windows-job-object".into(),
        ..Default::default()
    };

    unsafe {
        let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if job.is_null() {
            if opts.strict {
                return Err("windows sandbox fail-closed: CreateJobObjectW failed".into());
            }
            report.warnings.push("CreateJobObjectW failed".into());
            return Ok(report);
        }
        let mut info = JobObjectExtendedLimitInformation::default();
        info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_PROCESS_MEMORY
            | JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        info.basic_limit_information.active_process_limit = 1;
        info.process_memory_limit = (opts.data_limit_mb.max(64) as usize).saturating_mul(1024 * 1024);

        let ok_set = SetInformationJobObject(
            job,
            JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
            &info as *const _ as *const std::ffi::c_void,
            std::mem::size_of::<JobObjectExtendedLimitInformation>() as u32,
        ) != 0;
        let ok_assign = AssignProcessToJobObject(job, GetCurrentProcess()) != 0;
        if ok_set && ok_assign {
            report.pdeathsig = true;
            report.rlimits = true;
            report.rlimit_values.data_cur_bytes = info.process_memory_limit as u64;
            report.rlimit_values.data_max_bytes = info.process_memory_limit as u64;
        } else if opts.strict {
            return Err("windows sandbox fail-closed: Job Object limit/assign failed".into());
        } else {
            report.warnings.push("windows Job Object assignment incomplete".into());
        }
    }
    Ok(report)
}

#[cfg(not(any(target_os = "linux", target_os = "windows")))]
pub fn apply_worker_sandbox(_opts: SandboxOptions) -> Result<SandboxReport, String> {
    Ok(SandboxReport {
        landlock_abi: -1,
        landlock_status: "non-linux-non-windows host".into(),
        warnings: vec!["non-linux host: OS namespace/seccomp skipped".into()],
        ..Default::default()
    })
}

#[cfg(target_os = "linux")]
fn apply_landlock_deny_all() -> bool {
    #[repr(C)]
    struct LandlockRulesetAttr {
        handled_access_fs: u64,
    }
    const SYS_LANDLOCK_CREATE_RULESET: libc::c_long = 444;
    const SYS_LANDLOCK_RESTRICT_SELF: libc::c_long = 446;
    let attr = LandlockRulesetAttr {
        handled_access_fs: 0x1FFF,
    };
    unsafe {
        let fd = libc::syscall(
            SYS_LANDLOCK_CREATE_RULESET,
            &attr as *const LandlockRulesetAttr,
            std::mem::size_of::<LandlockRulesetAttr>(),
            0u32,
        );
        if fd < 0 {
            return false;
        }
        let rc = libc::syscall(SYS_LANDLOCK_RESTRICT_SELF, fd as libc::c_int, 0u32);
        libc::close(fd as libc::c_int);
        rc == 0
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn apply_seccomp_bpf(deny_fs_open: bool) -> bool {
    #[repr(C)]
    struct SockFilter {
        code: u16,
        jt: u8,
        jf: u8,
        k: u32,
    }
    #[repr(C)]
    struct SockFprog {
        len: u16,
        filter: *const SockFilter,
    }

    const BPF_LD: u16 = 0x00;
    const BPF_W: u16 = 0x00;
    const BPF_ABS: u16 = 0x20;
    const BPF_JMP: u16 = 0x05;
    const BPF_JEQ: u16 = 0x10;
    const BPF_K: u16 = 0x00;
    const BPF_RET: u16 = 0x06;

    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    const SECCOMP_RET_ERRNO_EPERM: u32 = 0x0005_0000 | (libc::EPERM as u32);
    const AUDIT_ARCH_X86_64: u32 = 0xc000_003e;

    let mut blocked: Vec<u32> = vec![42, 43, 49, 50, 59, 101, 165, 166, 288, 322];
    if deny_fs_open {
        // open(2), creat(85), openat(257), openat2(437)
        blocked.extend_from_slice(&[2, 85, 257, 437]);
    }

    let mut prog: Vec<SockFilter> = Vec::with_capacity(blocked.len() + 6);
    prog.push(SockFilter { code: BPF_LD | BPF_W | BPF_ABS, jt: 0, jf: 0, k: 4 });
    prog.push(SockFilter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt: 1,
        jf: 0,
        k: AUDIT_ARCH_X86_64,
    });
    prog.push(SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_ERRNO_EPERM });
    prog.push(SockFilter { code: BPF_LD | BPF_W | BPF_ABS, jt: 0, jf: 0, k: 0 });
    let total_blocked = blocked.len();
    for (idx, &nr) in blocked.iter().enumerate() {
        let jump_to_deny = (total_blocked - idx) as u8;
        prog.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: jump_to_deny,
            jf: 0,
            k: nr,
        });
    }
    prog.push(SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_ALLOW });
    prog.push(SockFilter { code: BPF_RET | BPF_K, jt: 0, jf: 0, k: SECCOMP_RET_ERRNO_EPERM });

    let fprog = SockFprog {
        len: prog.len() as u16,
        filter: prog.as_ptr(),
    };
    unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &fprog as *const SockFprog,
        ) == 0
    }
}

#[cfg(all(target_os = "linux", not(target_arch = "x86_64")))]
fn apply_seccomp_bpf(_deny_fs_open: bool) -> bool {
    false
}
