//! `jprof-bpf` — CO-RE eBPF programs and their generated skeletons.
//!
//! * `placeholder.bpf.c` proves the toolchain end to end (Phase 0).
//! * `sampler.bpf.c` is the Phase 1 CPU/off-CPU sampler: perf-event CPU
//!   samples and sched_switch/sched_wakeup blocked-time aggregation.
//! * `uring.bpf.c` is the Phase 3 io_uring + block I/O stitcher.
//! * `locks.bpf.c` is the Phase 4 futex wait contention tracker.

pub mod collector;
pub mod custom_collector;

/// Generated skeleton for `src/bpf/placeholder.bpf.c`.
pub mod placeholder {
    #![allow(clippy::all)]
    #![allow(non_camel_case_types)]
    #![allow(non_snake_case)]
    #![allow(dead_code)]
    include!(concat!(env!("OUT_DIR"), "/placeholder.skel.rs"));
}

/// Generated skeleton for `src/bpf/sampler.bpf.c`.
pub mod sampler {
    #![allow(clippy::all)]
    #![allow(non_camel_case_types)]
    #![allow(non_snake_case)]
    #![allow(dead_code)]
    include!(concat!(env!("OUT_DIR"), "/sampler.skel.rs"));
}

/// Generated skeleton for `src/bpf/locks.bpf.c`.
pub mod locks {
    #![allow(clippy::all)]
    #![allow(non_camel_case_types)]
    #![allow(non_snake_case)]
    #![allow(dead_code)]
    include!(concat!(env!("OUT_DIR"), "/locks.skel.rs"));
}

/// Generated skeleton for `src/bpf/uring.bpf.c`.
pub mod uring {
    #![allow(clippy::all)]
    #![allow(non_camel_case_types)]
    #![allow(non_snake_case)]
    #![allow(dead_code)]
    include!(concat!(env!("OUT_DIR"), "/uring.skel.rs"));
}

/// Generated skeleton for `src/bpf/custom.bpf.c`.
pub mod custom {
    #![allow(clippy::all)]
    #![allow(non_camel_case_types)]
    #![allow(non_snake_case)]
    #![allow(dead_code)]
    include!(concat!(env!("OUT_DIR"), "/custom.skel.rs"));
}

pub use custom::CustomSkel;
pub use locks::LocksSkel;
pub use placeholder::PlaceholderSkel;
pub use sampler::SamplerSkel;
pub use uring::UringSkel;
