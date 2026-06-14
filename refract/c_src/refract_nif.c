#define _GNU_SOURCE

#include <bpf/bpf.h>
#include <bpf/btf.h>
#include <bpf/libbpf.h>
#include <erl_nif.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/bpf.h>
#include <linux/if_link.h>
#include <net/if.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/utsname.h>
#include <unistd.h>

#ifndef BPF_F_TEST_RUN_ON_CPU
#define BPF_F_TEST_RUN_ON_CPU (1U << 0)
#endif
#ifndef BPF_F_BEFORE
#define BPF_F_BEFORE (1U << 3)
#endif
#ifndef BPF_F_AFTER
#define BPF_F_AFTER (1U << 4)
#endif
#ifndef BPF_F_LINK
#define BPF_F_LINK (1U << 13)
#endif
#ifndef BPF_F_RDONLY_PROG
#define BPF_F_RDONLY_PROG (1U << 7)
#endif

#define DEFAULT_LOG_BUF_SIZE (256u * 1024u)
#define MAX_LOG_BUF_SIZE (16u * 1024u * 1024u)
#define LIBBPF_CAPTURE_BUF_SIZE (64u * 1024u)
#define MAX_BATCH_SIZE 65536u
#define MAX_MAP_IDS_QUERY 4096u
#define MAX_RINGBUF_MAX_EVENTS (1u * 1024u * 1024u)
#define MAX_RINGBUF_PACKED_BYTES (64u * 1024u * 1024u)
#define RINGBUF_PACK_RETAIN_CAP (512u * 1024u)
#define PERCPU_STACK_BUF_SIZE 4096u
#define PIN_PATH_MAX 512u
#define MAX_TEST_RUN_DATA_SIZE (1u * 1024u * 1024u)
#define TEST_RUN_OUT_HEADROOM 256u
#define MAX_PROG_DUMP_BYTES (16u * 1024u * 1024u)
#define DEFAULT_ITER_READ_BYTES (4u * 1024u * 1024u)
#define MAX_ITER_READ_BYTES (64u * 1024u * 1024u)
#define BTF_RESOLVE_MAX_DEPTH 16

/* Cached atoms initialized in on_load */
static ERL_NIF_TERM am_ok;
static ERL_NIF_TERM am_error;
static ERL_NIF_TERM am_true;
static ERL_NIF_TERM am_false;
static ERL_NIF_TERM am_nil;
static ERL_NIF_TERM am_undefined;
static ERL_NIF_TERM am_closed;
static ERL_NIF_TERM am_already_loaded;
static ERL_NIF_TERM am_not_loaded;
static ERL_NIF_TERM am_not_found;
static ERL_NIF_TERM am_bad_size;
static ERL_NIF_TERM am_ingress;
static ERL_NIF_TERM am_egress;
static ERL_NIF_TERM am_default;
static ERL_NIF_TERM am_native;
static ERL_NIF_TERM am_generic;
static ERL_NIF_TERM am_hw;
static ERL_NIF_TERM am_first;
static ERL_NIF_TERM am_last;
static ERL_NIF_TERM am_before;
static ERL_NIF_TERM am_after;

/* Map keys */
static ERL_NIF_TERM am_object;
static ERL_NIF_TERM am_programs;
static ERL_NIF_TERM am_maps;
static ERL_NIF_TERM am_internal_maps;
static ERL_NIF_TERM am_object_name;
static ERL_NIF_TERM am_pin_root_path;
static ERL_NIF_TERM am_bpf_token_path;
static ERL_NIF_TERM am_relaxed_maps;
static ERL_NIF_TERM am_kernel_log_level;
static ERL_NIF_TERM am_kernel_log_size;
static ERL_NIF_TERM am_map_name;
static ERL_NIF_TERM am_offset;
static ERL_NIF_TERM am_size;
static ERL_NIF_TERM am_readonly;
static ERL_NIF_TERM am_bool;
static ERL_NIF_TERM am_u8;
static ERL_NIF_TERM am_u16;
static ERL_NIF_TERM am_u32;
static ERL_NIF_TERM am_u64;
static ERL_NIF_TERM am_i8;
static ERL_NIF_TERM am_i16;
static ERL_NIF_TERM am_i32;
static ERL_NIF_TERM am_i64;
static ERL_NIF_TERM am_be16;
static ERL_NIF_TERM am_be32;
static ERL_NIF_TERM am_be64;
static ERL_NIF_TERM am_string;
static ERL_NIF_TERM am_bytes;
static ERL_NIF_TERM am_retprobe;
static ERL_NIF_TERM am_bpf_cookie;
static ERL_NIF_TERM am_func_name;
static ERL_NIF_TERM am_func_offset;
static ERL_NIF_TERM am_ref_ctr_offset;
static ERL_NIF_TERM am_id;
static ERL_NIF_TERM am_tag;
static ERL_NIF_TERM am_name;
static ERL_NIF_TERM am_type;
static ERL_NIF_TERM am_type_id;
static ERL_NIF_TERM am_run_cnt;
static ERL_NIF_TERM am_run_time_ns;
static ERL_NIF_TERM am_recursion_misses;
static ERL_NIF_TERM am_verified_insns;
static ERL_NIF_TERM am_xlated_prog_len;
static ERL_NIF_TERM am_jited_prog_len;
static ERL_NIF_TERM am_btf_id;
static ERL_NIF_TERM am_gpl_compatible;
static ERL_NIF_TERM am_load_time_ns;
static ERL_NIF_TERM am_created_by_uid;
static ERL_NIF_TERM am_map_ids;
static ERL_NIF_TERM am_prog_id;
static ERL_NIF_TERM am_key_size;
static ERL_NIF_TERM am_value_size;
static ERL_NIF_TERM am_max_entries;

/* Probe, test_run, and prog_dump atoms */
static ERL_NIF_TERM am_platform;
static ERL_NIF_TERM am_linux;
static ERL_NIF_TERM am_supported;
static ERL_NIF_TERM am_kernel_release;
static ERL_NIF_TERM am_kernel_version;
static ERL_NIF_TERM am_btf_available;
static ERL_NIF_TERM am_jit_enabled;
static ERL_NIF_TERM am_euid;
static ERL_NIF_TERM am_cap_eff;
static ERL_NIF_TERM am_cap_bpf;
static ERL_NIF_TERM am_cap_net_admin;
static ERL_NIF_TERM am_cap_perfmon;
static ERL_NIF_TERM am_cap_sys_admin;
static ERL_NIF_TERM am_rlimit_memlock;
static ERL_NIF_TERM am_soft;
static ERL_NIF_TERM am_hard;
static ERL_NIF_TERM am_infinity;
static ERL_NIF_TERM am_bpf_token_supported;
static ERL_NIF_TERM am_progs;
static ERL_NIF_TERM am_links;
static ERL_NIF_TERM am_array;
static ERL_NIF_TERM am_hash;
static ERL_NIF_TERM am_lru_hash;
static ERL_NIF_TERM am_percpu_array;
static ERL_NIF_TERM am_percpu_hash;
static ERL_NIF_TERM am_lpm_trie;
static ERL_NIF_TERM am_ringbuf;
static ERL_NIF_TERM am_prog_array;
static ERL_NIF_TERM am_stack_trace;
static ERL_NIF_TERM am_xdp;
static ERL_NIF_TERM am_sched_cls;
static ERL_NIF_TERM am_cgroup_skb;
static ERL_NIF_TERM am_tracepoint;
static ERL_NIF_TERM am_kprobe;
static ERL_NIF_TERM am_tracing;
static ERL_NIF_TERM am_lsm;
static ERL_NIF_TERM am_raw_tracepoint;
static ERL_NIF_TERM am_ext;
static ERL_NIF_TERM am_xdp_link;
static ERL_NIF_TERM am_tcx;
static ERL_NIF_TERM am_cgroup_link;
static ERL_NIF_TERM am_link_update;
static ERL_NIF_TERM am_lookup_batch;
static ERL_NIF_TERM am_enable_stats;
static ERL_NIF_TERM am_repeat;
static ERL_NIF_TERM am_data_out_size;
static ERL_NIF_TERM am_cpu;
static ERL_NIF_TERM am_retval;
static ERL_NIF_TERM am_action;
static ERL_NIF_TERM am_duration_ns;
static ERL_NIF_TERM am_data_out;
static ERL_NIF_TERM am_aborted;
static ERL_NIF_TERM am_drop;
static ERL_NIF_TERM am_pass;
static ERL_NIF_TERM am_tx;
static ERL_NIF_TERM am_redirect;
static ERL_NIF_TERM am_raw;
static ERL_NIF_TERM am_xlated;
static ERL_NIF_TERM am_jited;

/* Resource types */
static ErlNifResourceType *object_res_type = NULL;
static ErlNifResourceType *link_res_type = NULL;
static ErlNifResourceType *ringbuf_res_type = NULL;
static ErlNifResourceType *stats_res_type = NULL;
static ErlNifResourceType *memfd_res_type = NULL;
static ErlNifResourceType *pinned_map_res_type = NULL;

typedef struct {
    char *buf;
    size_t cap;
    size_t len;
} LogCapture;

static _Thread_local LogCapture *tls_log_capture = NULL;

static int libbpf_print_cb(enum libbpf_print_level level, const char *fmt, va_list args) {
    (void)level;
    LogCapture *cap = tls_log_capture;
    if (cap == NULL || cap->buf == NULL || cap->len + 1 >= cap->cap) {
        return 0;
    }
    size_t avail = cap->cap - cap->len;
    int written = vsnprintf(cap->buf + cap->len, avail, fmt, args);
    if (written > 0) {
        size_t adv = (size_t)written;
        if (adv >= avail) {
            cap->len = cap->cap - 1;
        } else {
            cap->len += adv;
        }
    }
    return written;
}

typedef struct {
    ErlNifMutex *lock;
    struct bpf_object *obj;
    char *log_buf;
    size_t log_buf_sz;
    int loaded;
    int closed;
} ObjectRes;

typedef struct {
    ErlNifMutex *lock;
    struct bpf_link *link;
    int raw_fd;
    char *raw_pin_path;
    int pinned;
} LinkRes;

static int link_is_open_locked(const LinkRes *res) {
    return (res->link != NULL) || (res->raw_fd >= 0);
}

static int link_get_fd_locked(const LinkRes *res) {
    if (res->link != NULL) {
        return bpf_link__fd(res->link);
    }
    return res->raw_fd;
}

typedef enum {
    RB_CONSUME_NONE = 0,
    RB_CONSUME_LIST = 1,
    RB_CONSUME_PACKED = 2
} RingBufConsumeMode;

typedef struct {
    ErlNifMutex *lock;
    struct ring_buffer *rb;
    int epoll_fd;
    int map_fd;
    int selected;
    int kept_for_select;
    int closing;
    int closed;
    int has_mon;
    ErlNifMonitor mon;
    /* Reusable packed scratch buffer (protected by lock) */
    unsigned char *pack_buf;
    size_t pack_cap;
    /* Valid only while holding lock inside ringbuf_consume / ringbuf_consume_packed */
    RingBufConsumeMode consume_mode;
    ErlNifEnv *consume_env;
    ERL_NIF_TERM consume_list;
    size_t consume_count;
    size_t consume_max_events;
    size_t pack_len;
    size_t pack_max_bytes;
    int consume_hit_limit;
    int consume_oom;
} RingBufRes;

typedef struct {
    ErlNifMutex *lock;
    int fd;
    uint32_t map_type;
    uint32_t key_size;
    uint32_t value_size;
    uint32_t max_entries;
} PinnedMapRes;

typedef struct {
    ErlNifMutex *lock;
    int fd;
} StatsGuardRes;

typedef struct {
    ErlNifMutex *lock;
    int fd;
} MemfdRes;

static ERL_NIF_TERM make_binary_from_cstr(ErlNifEnv *env, const char *s) {
    if (s == NULL) {
        s = "";
    }
    size_t len = strlen(s);
    ERL_NIF_TERM term;
    unsigned char *dst = enif_make_new_binary(env, len, &term);
    if (len > 0) {
        memcpy(dst, s, len);
    }
    return term;
}

static ERL_NIF_TERM make_binary_from_bytes(ErlNifEnv *env, const void *data, size_t len) {
    ERL_NIF_TERM term;
    unsigned char *dst = enif_make_new_binary(env, len, &term);
    if (len > 0) {
        memcpy(dst, data, len);
    }
    return term;
}

static int inspect_cstr_binary(ErlNifEnv *env, ERL_NIF_TERM term, char *out, size_t out_sz) {
    ErlNifBinary bin;
    if (!enif_inspect_binary(env, term, &bin)) {
        return 0;
    }
    if (bin.size >= out_sz) {
        return 0;
    }
    if (memchr(bin.data, '\0', bin.size) != NULL) {
        return 0;
    }
    memcpy(out, bin.data, bin.size);
    out[bin.size] = '\0';
    return 1;
}

static ERL_NIF_TERM errno_to_atom(ErlNifEnv *env, int err) {
    if (err < 0) {
        err = -err;
    }
    switch (err) {
        case EPERM: return enif_make_atom(env, "eperm");
        case ENOENT: return enif_make_atom(env, "enoent");
        case ESRCH: return enif_make_atom(env, "esrch");
        case EINTR: return enif_make_atom(env, "eintr");
        case EIO: return enif_make_atom(env, "eio");
        case E2BIG: return enif_make_atom(env, "e2big");
        case EBADF: return enif_make_atom(env, "ebadf");
        case EAGAIN: return enif_make_atom(env, "eagain");
        case ENOMEM: return enif_make_atom(env, "enomem");
        case EACCES: return enif_make_atom(env, "eacces");
        case EFAULT: return enif_make_atom(env, "efault");
        case EBUSY: return enif_make_atom(env, "ebusy");
        case EEXIST: return enif_make_atom(env, "eexist");
        case ENODEV: return enif_make_atom(env, "enodev");
        case ENOTDIR: return enif_make_atom(env, "enotdir");
        case EINVAL: return enif_make_atom(env, "einval");
        case ENOSPC: return enif_make_atom(env, "enospc");
        case EOPNOTSUPP: return enif_make_atom(env, "eopnotsupp");
        case EAFNOSUPPORT: return enif_make_atom(env, "eafnosupport");
#if defined(ENOTSUP) && (ENOTSUP != EOPNOTSUPP)
        case ENOTSUP: return enif_make_atom(env, "enotsup");
#endif
        case ERANGE: return enif_make_atom(env, "erange");
        default:
            return enif_make_tuple2(env, enif_make_atom(env, "errno"), enif_make_int(env, err));
    }
}

static ERL_NIF_TERM make_error(ErlNifEnv *env, ERL_NIF_TERM reason) {
    return enif_make_tuple2(env, am_error, reason);
}

static ERL_NIF_TERM make_errno_error(ErlNifEnv *env, int err) {
    return make_error(env, errno_to_atom(env, err));
}

static ERL_NIF_TERM prog_type_to_atom(ErlNifEnv *env, uint32_t type) {
    switch (type) {
        case BPF_PROG_TYPE_SOCKET_FILTER: return enif_make_atom(env, "socket_filter");
        case BPF_PROG_TYPE_KPROBE: return enif_make_atom(env, "kprobe");
        case BPF_PROG_TYPE_SCHED_CLS: return enif_make_atom(env, "sched_cls");
        case BPF_PROG_TYPE_SCHED_ACT: return enif_make_atom(env, "sched_act");
        case BPF_PROG_TYPE_TRACEPOINT: return enif_make_atom(env, "tracepoint");
        case BPF_PROG_TYPE_XDP: return enif_make_atom(env, "xdp");
        case BPF_PROG_TYPE_PERF_EVENT: return enif_make_atom(env, "perf_event");
        case BPF_PROG_TYPE_CGROUP_SKB: return enif_make_atom(env, "cgroup_skb");
        case BPF_PROG_TYPE_CGROUP_SOCK: return enif_make_atom(env, "cgroup_sock");
        case BPF_PROG_TYPE_RAW_TRACEPOINT: return enif_make_atom(env, "raw_tracepoint");
        case BPF_PROG_TYPE_TRACING: return enif_make_atom(env, "tracing");
        case BPF_PROG_TYPE_STRUCT_OPS: return enif_make_atom(env, "struct_ops");
        case BPF_PROG_TYPE_EXT: return enif_make_atom(env, "ext");
        case BPF_PROG_TYPE_LSM: return enif_make_atom(env, "lsm");
        default: return enif_make_atom(env, "unknown");
    }
}

static ERL_NIF_TERM link_type_to_atom(ErlNifEnv *env, uint32_t type) {
    switch (type) {
        case BPF_LINK_TYPE_RAW_TRACEPOINT: return enif_make_atom(env, "raw_tracepoint");
        case BPF_LINK_TYPE_TRACING: return enif_make_atom(env, "tracing");
        case BPF_LINK_TYPE_CGROUP: return enif_make_atom(env, "cgroup");
        case BPF_LINK_TYPE_ITER: return enif_make_atom(env, "iter");
        case BPF_LINK_TYPE_NETNS: return enif_make_atom(env, "netns");
        case BPF_LINK_TYPE_XDP: return enif_make_atom(env, "xdp");
        case BPF_LINK_TYPE_PERF_EVENT: return enif_make_atom(env, "perf_event");
        case BPF_LINK_TYPE_KPROBE_MULTI: return enif_make_atom(env, "kprobe_multi");
        case BPF_LINK_TYPE_STRUCT_OPS: return enif_make_atom(env, "struct_ops");
        case BPF_LINK_TYPE_NETFILTER: return enif_make_atom(env, "netfilter");
        case BPF_LINK_TYPE_TCX: return enif_make_atom(env, "tcx");
        case BPF_LINK_TYPE_UPROBE_MULTI: return enif_make_atom(env, "uprobe_multi");
        case BPF_LINK_TYPE_NETKIT: return enif_make_atom(env, "netkit");
        default: return enif_make_atom(env, "unknown");
    }
}

static ERL_NIF_TERM map_type_to_atom(ErlNifEnv *env, uint32_t type) {
    switch (type) {
        case BPF_MAP_TYPE_HASH: return am_hash;
        case BPF_MAP_TYPE_ARRAY: return am_array;
        case BPF_MAP_TYPE_PROG_ARRAY: return enif_make_atom(env, "prog_array");
        case BPF_MAP_TYPE_PERF_EVENT_ARRAY: return enif_make_atom(env, "perf_event_array");
        case BPF_MAP_TYPE_PERCPU_HASH: return am_percpu_hash;
        case BPF_MAP_TYPE_PERCPU_ARRAY: return am_percpu_array;
        case BPF_MAP_TYPE_STACK_TRACE: return enif_make_atom(env, "stack_trace");
        case BPF_MAP_TYPE_CGROUP_ARRAY: return enif_make_atom(env, "cgroup_array");
        case BPF_MAP_TYPE_LRU_HASH: return am_lru_hash;
        case BPF_MAP_TYPE_LRU_PERCPU_HASH: return enif_make_atom(env, "lru_percpu_hash");
        case BPF_MAP_TYPE_LPM_TRIE: return am_lpm_trie;
        case BPF_MAP_TYPE_ARRAY_OF_MAPS: return enif_make_atom(env, "array_of_maps");
        case BPF_MAP_TYPE_HASH_OF_MAPS: return enif_make_atom(env, "hash_of_maps");
        case BPF_MAP_TYPE_DEVMAP: return enif_make_atom(env, "devmap");
        case BPF_MAP_TYPE_SOCKMAP: return enif_make_atom(env, "sockmap");
        case BPF_MAP_TYPE_CPUMAP: return enif_make_atom(env, "cpumap");
        case BPF_MAP_TYPE_XSKMAP: return enif_make_atom(env, "xskmap");
        case BPF_MAP_TYPE_SOCKHASH: return enif_make_atom(env, "sockhash");
        case BPF_MAP_TYPE_QUEUE: return enif_make_atom(env, "queue");
        case BPF_MAP_TYPE_STACK: return enif_make_atom(env, "stack");
        case BPF_MAP_TYPE_RINGBUF: return am_ringbuf;
        default: return enif_make_atom(env, "unknown");
    }
}

static ERL_NIF_TERM xdp_action_to_term(ErlNifEnv *env, uint32_t retval) {
    switch (retval) {
        case XDP_ABORTED: return am_aborted;
        case XDP_DROP: return am_drop;
        case XDP_PASS: return am_pass;
        case XDP_TX: return am_tx;
        case XDP_REDIRECT: return am_redirect;
        default: return enif_make_tuple2(env, am_raw, enif_make_uint(env, retval));
    }
}

static int is_percpu_map_type(uint32_t type) {
    switch (type) {
        case BPF_MAP_TYPE_PERCPU_HASH:
        case BPF_MAP_TYPE_PERCPU_ARRAY:
        case BPF_MAP_TYPE_LRU_PERCPU_HASH:
        case BPF_MAP_TYPE_PERCPU_CGROUP_STORAGE:
            return 1;
        default:
            return 0;
    }
}

static size_t effective_map_value_size(uint32_t type, uint32_t raw_value_size) {
    if (!is_percpu_map_type(type)) {
        return (size_t)raw_value_size;
    }
    int ncpus = libbpf_num_possible_cpus();
    if (ncpus <= 0) {
        ncpus = 1;
    }
    size_t aligned = ((size_t)raw_value_size + 7u) & ~7u;
    return aligned * (size_t)ncpus;
}

static int fd_matches_anon_inode(int fd, const char *expected) {
    char proc_fd[64];
    char target[128];
    snprintf(proc_fd, sizeof(proc_fd), "/proc/self/fd/%d", fd);
    ssize_t n = readlink(proc_fd, target, sizeof(target) - 1);
    if (n < 0) {
        /* If /proc is unavailable, do not reject solely on procfs lookup */
        return 1;
    }
    target[n] = '\0';
    return strcmp(target, expected) == 0;
}

static int fd_is_bpf_link(int fd) {
    char proc_fd[64];
    char target[128];
    snprintf(proc_fd, sizeof(proc_fd), "/proc/self/fd/%d", fd);
    ssize_t n = readlink(proc_fd, target, sizeof(target) - 1);
    if (n < 0) {
        return 0;
    }
    target[n] = '\0';
    return strcmp(target, "anon_inode:bpf-link") == 0;
}

static ERL_NIF_TERM combine_diag_logs(ErlNifEnv *env, const char *kernel_log, const char *libbpf_log) {
    size_t klen = (kernel_log != NULL) ? strlen(kernel_log) : 0;
    size_t llen = (libbpf_log != NULL) ? strlen(libbpf_log) : 0;
    if (klen > 0 && llen > 0) {
        size_t total = klen + 1 + llen;
        ERL_NIF_TERM term;
        unsigned char *dst = enif_make_new_binary(env, total, &term);
        memcpy(dst, kernel_log, klen);
        dst[klen] = '\n';
        memcpy(dst + klen + 1, libbpf_log, llen);
        return term;
    } else if (klen > 0) {
        return make_binary_from_bytes(env, kernel_log, klen);
    } else {
        return make_binary_from_bytes(env, libbpf_log ? libbpf_log : "", llen);
    }
}

/* ==================== Resource Destructors & Callbacks ==================== */

static void object_dtor(ErlNifEnv *env, void *obj) {
    (void)env;
    ObjectRes *res = (ObjectRes *)obj;
    if (res->obj != NULL) {
        bpf_object__close(res->obj);
        res->obj = NULL;
    }
    if (res->log_buf != NULL) {
        free(res->log_buf);
        res->log_buf = NULL;
    }
    if (res->lock != NULL) {
        enif_mutex_destroy(res->lock);
        res->lock = NULL;
    }
}

static void link_dtor(ErlNifEnv *env, void *obj) {
    (void)env;
    LinkRes *res = (LinkRes *)obj;
    if (res->link != NULL) {
        /*
         * For FD-based links (XDP, TCX, modern tracepoint, bpf_link__open),
         * bpf_link__destroy() closes only the userspace FD without unpinning.
         * When pinned in bpffs, closing the FD preserves the live kernel link
         * without leaking the FD. For non-FD legacy links, disconnect first so
         * the underlying attachment is not torn down.
         */
        if (res->pinned && bpf_link__fd(res->link) < 0) {
            bpf_link__disconnect(res->link);
        }
        bpf_link__destroy(res->link);
        res->link = NULL;
    }
    if (res->raw_fd >= 0) {
        close(res->raw_fd);
        res->raw_fd = -1;
    }
    if (res->raw_pin_path != NULL) {
        free(res->raw_pin_path);
        res->raw_pin_path = NULL;
    }
    if (res->lock != NULL) {
        enif_mutex_destroy(res->lock);
        res->lock = NULL;
    }
}

static void ringbuf_free_locked(RingBufRes *res) {
    if (res->rb != NULL) {
        ring_buffer__free(res->rb);
        res->rb = NULL;
    }
    if (res->map_fd >= 0) {
        close(res->map_fd);
        res->map_fd = -1;
    }
    if (res->pack_buf != NULL) {
        free(res->pack_buf);
        res->pack_buf = NULL;
    }
    res->pack_cap = 0;
    res->epoll_fd = -1;
    res->closed = 1;
    res->closing = 1;
}

static void ringbuf_initiate_stop(ErlNifEnv *env, RingBufRes *res) {
    int epfd = -1;
    int need_select_stop = 0;
    int release_kept = 0;

    enif_mutex_lock(res->lock);
    if (res->closed || res->closing) {
        enif_mutex_unlock(res->lock);
        return;
    }
    res->closing = 1;
    if (res->has_mon) {
        enif_demonitor_process(env, res, &res->mon);
        res->has_mon = 0;
    }
    if (res->selected && res->epoll_fd >= 0) {
        epfd = res->epoll_fd;
        need_select_stop = 1;
    } else {
        ringbuf_free_locked(res);
        if (res->kept_for_select) {
            res->kept_for_select = 0;
            release_kept = 1;
        }
    }
    enif_mutex_unlock(res->lock);

    if (need_select_stop) {
        int ret = enif_select(env, (ErlNifEvent)epfd, ERL_NIF_SELECT_STOP, res, NULL, am_undefined);
        if (ret < 0 || !(ret & ERL_NIF_SELECT_STOP_SCHEDULED)) {
            enif_mutex_lock(res->lock);
            if (!res->closed) {
                ringbuf_free_locked(res);
            }
            if (res->kept_for_select) {
                res->kept_for_select = 0;
                release_kept = 1;
            }
            enif_mutex_unlock(res->lock);
        }
    }

    if (release_kept) {
        enif_release_resource(res);
    }
}

static void ringbuf_stop(ErlNifEnv *env, void *obj, ErlNifEvent event, int is_direct_call) {
    (void)env;
    (void)event;
    (void)is_direct_call;
    RingBufRes *res = (RingBufRes *)obj;
    int release_kept = 0;
    enif_mutex_lock(res->lock);
    if (!res->closed) {
        ringbuf_free_locked(res);
    }
    if (res->kept_for_select) {
        res->kept_for_select = 0;
        release_kept = 1;
    }
    enif_mutex_unlock(res->lock);
    if (release_kept) {
        enif_release_resource(res);
    }
}

static void ringbuf_down(ErlNifEnv *env, void *obj, ErlNifPid *pid, ErlNifMonitor *mon) {
    (void)pid;
    (void)mon;
    RingBufRes *res = (RingBufRes *)obj;
    enif_mutex_lock(res->lock);
    res->has_mon = 0;
    enif_mutex_unlock(res->lock);
    ringbuf_initiate_stop(env, res);
}

static void ringbuf_dtor(ErlNifEnv *env, void *obj) {
    (void)env;
    RingBufRes *res = (RingBufRes *)obj;
    if (!res->closed) {
        ringbuf_free_locked(res);
    }
    if (res->lock != NULL) {
        enif_mutex_destroy(res->lock);
        res->lock = NULL;
    }
}

static void stats_dtor(ErlNifEnv *env, void *obj) {
    (void)env;
    StatsGuardRes *res = (StatsGuardRes *)obj;
    if (res->fd >= 0) {
        close(res->fd);
        res->fd = -1;
    }
    if (res->lock != NULL) {
        enif_mutex_destroy(res->lock);
        res->lock = NULL;
    }
}

static void memfd_dtor(ErlNifEnv *env, void *obj) {
    (void)env;
    MemfdRes *res = (MemfdRes *)obj;
    if (res->fd >= 0) {
        close(res->fd);
        res->fd = -1;
    }
    if (res->lock != NULL) {
        enif_mutex_destroy(res->lock);
        res->lock = NULL;
    }
}

static void pinned_map_dtor(ErlNifEnv *env, void *obj) {
    (void)env;
    PinnedMapRes *res = (PinnedMapRes *)obj;
    if (res->fd >= 0) {
        close(res->fd);
        res->fd = -1;
    }
    if (res->lock != NULL) {
        enif_mutex_destroy(res->lock);
        res->lock = NULL;
    }
}

/* ==================== Object Lifecycle ==================== */

static ERL_NIF_TERM nif_object_open_mem(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    if (argc != 2) {
        return enif_make_badarg(env);
    }
    ErlNifBinary elf_bin;
    if (!enif_inspect_binary(env, argv[0], &elf_bin) || elf_bin.size == 0) {
        return enif_make_badarg(env);
    }
    if (!enif_is_map(env, argv[1])) {
        return enif_make_badarg(env);
    }

    char obj_name[128] = {0};
    char pin_root[512] = {0};
    char token_path[PIN_PATH_MAX] = {0};
    bool has_obj_name = false;
    bool has_pin_root = false;
    bool has_token_path = false;
    bool relaxed_maps = false;
    uint32_t kernel_log_level = 0;
    size_t kernel_log_size = DEFAULT_LOG_BUF_SIZE;

    ERL_NIF_TERM val;
    if (enif_get_map_value(env, argv[1], am_object_name, &val)) {
        if (!inspect_cstr_binary(env, val, obj_name, sizeof(obj_name))) {
            return enif_make_badarg(env);
        }
        has_obj_name = true;
    }
    if (enif_get_map_value(env, argv[1], am_pin_root_path, &val)) {
        if (!inspect_cstr_binary(env, val, pin_root, sizeof(pin_root))) {
            return enif_make_badarg(env);
        }
        has_pin_root = true;
    }
    if (enif_get_map_value(env, argv[1], am_bpf_token_path, &val)) {
        if (!enif_is_identical(val, am_nil)) {
            if (!inspect_cstr_binary(env, val, token_path, sizeof(token_path)) ||
                token_path[0] == '\0') {
                return enif_make_badarg(env);
            }
            has_token_path = true;
        }
    }
    if (enif_get_map_value(env, argv[1], am_relaxed_maps, &val)) {
        if (enif_is_identical(val, am_true)) {
            relaxed_maps = true;
        } else if (!enif_is_identical(val, am_false)) {
            return enif_make_badarg(env);
        }
    }
    if (enif_get_map_value(env, argv[1], am_kernel_log_level, &val)) {
        unsigned int lvl = 0;
        if (!enif_get_uint(env, val, &lvl)) {
            return enif_make_badarg(env);
        }
        kernel_log_level = lvl;
    }
    if (enif_get_map_value(env, argv[1], am_kernel_log_size, &val)) {
        unsigned long sz = 0;
        if (!enif_get_ulong(env, val, &sz) || sz < 4096 || sz > MAX_LOG_BUF_SIZE) {
            return enif_make_badarg(env);
        }
        kernel_log_size = (size_t)sz;
    }

    char *log_buf = (char *)calloc(1, kernel_log_size);
    if (log_buf == NULL) {
        return make_errno_error(env, ENOMEM);
    }

    char *cap_buf = (char *)calloc(1, LIBBPF_CAPTURE_BUF_SIZE);
    if (cap_buf == NULL) {
        free(log_buf);
        return make_errno_error(env, ENOMEM);
    }

    LIBBPF_OPTS(bpf_object_open_opts, open_opts);
    if (has_obj_name) {
        open_opts.object_name = obj_name;
    }
    if (has_pin_root) {
        open_opts.pin_root_path = pin_root;
    }
    if (has_token_path) {
        open_opts.bpf_token_path = token_path;
    }
    open_opts.relaxed_maps = relaxed_maps;
    open_opts.kernel_log_buf = log_buf;
    open_opts.kernel_log_size = kernel_log_size;
    open_opts.kernel_log_level = kernel_log_level;

    LogCapture cap = {.buf = cap_buf, .cap = LIBBPF_CAPTURE_BUF_SIZE, .len = 0};
    tls_log_capture = &cap;
    errno = 0;
    struct bpf_object *obj = bpf_object__open_mem(elf_bin.data, elf_bin.size, &open_opts);
    int saved_errno = errno;
    tls_log_capture = NULL;

    if (obj == NULL) {
        if (saved_errno == 0) {
            saved_errno = EINVAL;
        }
        ERL_NIF_TERM diag = combine_diag_logs(env, log_buf, cap_buf);
        free(cap_buf);
        free(log_buf);
        return make_error(env, enif_make_tuple2(env, errno_to_atom(env, saved_errno), diag));
    }
    free(cap_buf);

    ObjectRes *res = (ObjectRes *)enif_alloc_resource(object_res_type, sizeof(ObjectRes));
    if (res == NULL) {
        bpf_object__close(obj);
        free(log_buf);
        return make_errno_error(env, ENOMEM);
    }
    res->lock = enif_mutex_create("refract_object");
    if (res->lock == NULL) {
        bpf_object__close(obj);
        free(log_buf);
        enif_release_resource(res);
        return make_errno_error(env, ENOMEM);
    }
    res->obj = obj;
    res->log_buf = log_buf;
    res->log_buf_sz = kernel_log_size;
    res->loaded = 0;
    res->closed = 0;

    ERL_NIF_TERM prog_list = enif_make_list(env, 0);
    struct bpf_program *prog;
    bpf_object__for_each_program(prog, obj) {
        const char *pname = bpf_program__name(prog);
        prog_list = enif_make_list_cell(env, make_binary_from_cstr(env, pname), prog_list);
    }
    ERL_NIF_TERM prog_list_rev;
    enif_make_reverse_list(env, prog_list, &prog_list_rev);

    ERL_NIF_TERM map_list = enif_make_list(env, 0);
    ERL_NIF_TERM internal_map_list = enif_make_list(env, 0);
    struct bpf_map *map;
    bpf_object__for_each_map(map, obj) {
        const char *mname = bpf_map__name(map);
        ERL_NIF_TERM mterm = make_binary_from_cstr(env, mname);
        map_list = enif_make_list_cell(env, mterm, map_list);
        if (bpf_map__is_internal(map)) {
            internal_map_list = enif_make_list_cell(env, mterm, internal_map_list);
        }
    }
    ERL_NIF_TERM map_list_rev;
    enif_make_reverse_list(env, map_list, &map_list_rev);
    ERL_NIF_TERM internal_map_list_rev;
    enif_make_reverse_list(env, internal_map_list, &internal_map_list_rev);

    ERL_NIF_TERM obj_term = enif_make_resource(env, res);
    enif_release_resource(res);

    ERL_NIF_TERM out_map = enif_make_new_map(env);
    enif_make_map_put(env, out_map, am_object, obj_term, &out_map);
    enif_make_map_put(env, out_map, am_programs, prog_list_rev, &out_map);
    enif_make_map_put(env, out_map, am_maps, map_list_rev, &out_map);
    enif_make_map_put(env, out_map, am_internal_maps, internal_map_list_rev, &out_map);

    return enif_make_tuple2(env, am_ok, out_map);
}

static ERL_NIF_TERM nif_object_close(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    ObjectRes *res = NULL;
    if (argc != 1 || !enif_get_resource(env, argv[0], object_res_type, (void **)&res)) {
        return enif_make_badarg(env);
    }
    enif_mutex_lock(res->lock);
    if (!res->closed && res->obj != NULL) {
        bpf_object__close(res->obj);
        res->obj = NULL;
        res->closed = 1;
    }
    enif_mutex_unlock(res->lock);
    return am_ok;
}

static ERL_NIF_TERM nif_map_reuse_fd(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    ObjectRes *res = NULL;
    char map_name[128];
    if (argc != 3 ||
        !enif_get_resource(env, argv[0], object_res_type, (void **)&res) ||
        !inspect_cstr_binary(env, argv[1], map_name, sizeof(map_name))) {
        return enif_make_badarg(env);
    }

    int reuse_fd = -1;
    int fd_int = -1;
    RingBufRes *rb_src = NULL;
    PinnedMapRes *pmap_src = NULL;
    const ERL_NIF_TERM *tuple_elems = NULL;
    int tuple_arity = 0;

    if (enif_get_int(env, argv[2], &fd_int)) {
        if (fd_int < 0) {
            return make_errno_error(env, EBADF);
        }
        reuse_fd = fd_int;
    } else if (enif_get_resource(env, argv[2], ringbuf_res_type, (void **)&rb_src)) {
        enif_mutex_lock(rb_src->lock);
        reuse_fd = rb_src->closed ? -1 : rb_src->map_fd;
        enif_mutex_unlock(rb_src->lock);
        if (reuse_fd < 0) {
            return make_error(env, am_closed);
        }
    } else if (enif_get_resource(env, argv[2], pinned_map_res_type, (void **)&pmap_src)) {
        enif_mutex_lock(pmap_src->lock);
        reuse_fd = pmap_src->fd;
        enif_mutex_unlock(pmap_src->lock);
        if (reuse_fd < 0) {
            return make_error(env, am_closed);
        }
    } else if (enif_get_tuple(env, argv[2], &tuple_arity, &tuple_elems) && tuple_arity == 2) {
        ObjectRes *src_obj = NULL;
        char src_map_name[128];
        if (!enif_get_resource(env, tuple_elems[0], object_res_type, (void **)&src_obj) ||
            !inspect_cstr_binary(env, tuple_elems[1], src_map_name, sizeof(src_map_name))) {
            return enif_make_badarg(env);
        }
        if (src_obj == res) {
            return make_errno_error(env, EINVAL);
        }
        enif_mutex_lock(src_obj->lock);
        if (src_obj->closed || src_obj->obj == NULL) {
            enif_mutex_unlock(src_obj->lock);
            return make_error(env, am_closed);
        }
        if (!src_obj->loaded) {
            enif_mutex_unlock(src_obj->lock);
            return make_error(env, am_not_loaded);
        }
        struct bpf_map *src_map = bpf_object__find_map_by_name(src_obj->obj, src_map_name);
        if (src_map == NULL) {
            enif_mutex_unlock(src_obj->lock);
            return make_error(env, am_not_found);
        }
        reuse_fd = bpf_map__fd(src_map);
        enif_mutex_unlock(src_obj->lock);
        if (reuse_fd < 0) {
            return make_errno_error(env, EBADF);
        }
    } else {
        return enif_make_badarg(env);
    }

    enif_mutex_lock(res->lock);
    if (res->closed || res->obj == NULL) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_closed);
    }
    if (res->loaded) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_already_loaded);
    }
    struct bpf_map *target = bpf_object__find_map_by_name(res->obj, map_name);
    if (target == NULL) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_not_found);
    }
    int err = bpf_map__reuse_fd(target, reuse_fd);
    enif_mutex_unlock(res->lock);

    if (err != 0) {
        return make_errno_error(env, -err);
    }
    return am_ok;
}

static ERL_NIF_TERM nif_object_load(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    ObjectRes *res = NULL;
    if (argc != 1 || !enif_get_resource(env, argv[0], object_res_type, (void **)&res)) {
        return enif_make_badarg(env);
    }

    char *cap_buf = (char *)calloc(1, LIBBPF_CAPTURE_BUF_SIZE);
    if (cap_buf == NULL) {
        return make_errno_error(env, ENOMEM);
    }

    enif_mutex_lock(res->lock);
    if (res->closed || res->obj == NULL) {
        enif_mutex_unlock(res->lock);
        free(cap_buf);
        return make_error(env, am_closed);
    }
    if (res->loaded) {
        enif_mutex_unlock(res->lock);
        free(cap_buf);
        return make_error(env, am_already_loaded);
    }

    res->log_buf[0] = '\0';
    LogCapture cap = {.buf = cap_buf, .cap = LIBBPF_CAPTURE_BUF_SIZE, .len = 0};
    tls_log_capture = &cap;
    int err = bpf_object__load(res->obj);
    tls_log_capture = NULL;

    if (err != 0) {
        ERL_NIF_TERM diag = combine_diag_logs(env, res->log_buf, cap_buf);
        enif_mutex_unlock(res->lock);
        free(cap_buf);
        return make_error(env, enif_make_tuple2(env, errno_to_atom(env, -err), diag));
    }

    res->loaded = 1;
    enif_mutex_unlock(res->lock);
    free(cap_buf);
    return am_ok;
}

static ERL_NIF_TERM nif_prog_fd(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    ObjectRes *res = NULL;
    char prog_name[128];
    if (argc != 2 ||
        !enif_get_resource(env, argv[0], object_res_type, (void **)&res) ||
        !inspect_cstr_binary(env, argv[1], prog_name, sizeof(prog_name))) {
        return enif_make_badarg(env);
    }

    enif_mutex_lock(res->lock);
    if (res->closed || res->obj == NULL) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_closed);
    }
    if (!res->loaded) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_not_loaded);
    }
    struct bpf_program *prog = bpf_object__find_program_by_name(res->obj, prog_name);
    if (prog == NULL) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_not_found);
    }
    int fd = bpf_program__fd(prog);
    enif_mutex_unlock(res->lock);
    if (fd < 0) {
        return make_errno_error(env, EBADF);
    }
    return enif_make_tuple2(env, am_ok, enif_make_int(env, fd));
}

static ERL_NIF_TERM nif_prog_set_autoload(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    ObjectRes *res = NULL;
    char prog_name[128];
    bool autoload = false;
    if (argc != 3 ||
        !enif_get_resource(env, argv[0], object_res_type, (void **)&res) ||
        !inspect_cstr_binary(env, argv[1], prog_name, sizeof(prog_name))) {
        return enif_make_badarg(env);
    }
    if (enif_is_identical(argv[2], am_true)) {
        autoload = true;
    } else if (enif_is_identical(argv[2], am_false)) {
        autoload = false;
    } else {
        return enif_make_badarg(env);
    }

    enif_mutex_lock(res->lock);
    if (res->closed || res->obj == NULL) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_closed);
    }
    if (res->loaded) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_already_loaded);
    }
    struct bpf_program *prog = bpf_object__find_program_by_name(res->obj, prog_name);
    if (prog == NULL) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_not_found);
    }
    int err = bpf_program__set_autoload(prog, autoload);
    enif_mutex_unlock(res->lock);

    if (err != 0) {
        return make_errno_error(env, -err);
    }
    return am_ok;
}

static ERL_NIF_TERM nif_prog_set_attach_target(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    ObjectRes *res = NULL;
    char prog_name[128];
    int target_prog_fd = 0;
    char func_name[256];
    if (argc != 4 ||
        !enif_get_resource(env, argv[0], object_res_type, (void **)&res) ||
        !inspect_cstr_binary(env, argv[1], prog_name, sizeof(prog_name)) ||
        !enif_get_int(env, argv[2], &target_prog_fd) ||
        target_prog_fd < 0 ||
        !inspect_cstr_binary(env, argv[3], func_name, sizeof(func_name)) ||
        func_name[0] == '\0') {
        return enif_make_badarg(env);
    }

    enif_mutex_lock(res->lock);
    if (res->closed || res->obj == NULL) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_closed);
    }
    if (res->loaded) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_already_loaded);
    }
    struct bpf_program *prog = bpf_object__find_program_by_name(res->obj, prog_name);
    if (prog == NULL) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_not_found);
    }
    int err = bpf_program__set_attach_target(prog, target_prog_fd, func_name);
    enif_mutex_unlock(res->lock);

    if (err != 0) {
        return make_errno_error(env, -err);
    }
    return am_ok;
}

static __u32 btf_skip_mods_and_typedefs(const struct btf *btf, __u32 tid) {
    for (int i = 0; i < BTF_RESOLVE_MAX_DEPTH && tid != 0; i++) {
        const struct btf_type *t = btf__type_by_id(btf, tid);
        if (t == NULL) {
            return 0;
        }
        if (btf_is_const(t) || btf_is_volatile(t) || btf_is_restrict(t) ||
            btf_is_type_tag(t) || btf_is_typedef(t)) {
            tid = t->type;
        } else {
            break;
        }
    }
    return tid;
}

static ERL_NIF_TERM btf_resolve_type(
    ErlNifEnv *env,
    const struct btf *btf,
    __u32 tid,
    uint32_t fallback_sz,
    int depth
) {
    if (depth > BTF_RESOLVE_MAX_DEPTH || tid == 0) {
        return enif_make_tuple2(env, am_raw, enif_make_uint(env, fallback_sz));
    }

    __u32 cur = tid;
    for (int i = 0; i < BTF_RESOLVE_MAX_DEPTH && cur != 0; i++) {
        const struct btf_type *t = btf__type_by_id(btf, cur);
        if (t == NULL) {
            return enif_make_tuple2(env, am_raw, enif_make_uint(env, fallback_sz));
        }
        if (btf_is_const(t) || btf_is_volatile(t) || btf_is_restrict(t) || btf_is_type_tag(t)) {
            cur = t->type;
            continue;
        }
        if (btf_is_typedef(t)) {
            const char *tname = btf__name_by_offset(btf, t->name_off);
            if (tname != NULL) {
                if (strcmp(tname, "__be16") == 0) {
                    return am_be16;
                }
                if (strcmp(tname, "__be32") == 0) {
                    return am_be32;
                }
                if (strcmp(tname, "__be64") == 0) {
                    return am_be64;
                }
            }
            cur = t->type;
            continue;
        }
        break;
    }

    const struct btf_type *t = btf__type_by_id(btf, cur);
    if (t == NULL) {
        return enif_make_tuple2(env, am_raw, enif_make_uint(env, fallback_sz));
    }

    if (btf_is_int(t)) {
        uint32_t enc = btf_int_encoding(t);
        uint32_t sz = t->size;
        const char *iname = btf__name_by_offset(btf, t->name_off);
        if ((enc & BTF_INT_BOOL) || (sz == 1 && iname != NULL && strcmp(iname, "_Bool") == 0)) {
            return am_bool;
        }
        if (enc & BTF_INT_SIGNED) {
            switch (sz) {
                case 1: return am_i8;
                case 2: return am_i16;
                case 4: return am_i32;
                case 8: return am_i64;
                default: break;
            }
        } else {
            switch (sz) {
                case 1: return am_u8;
                case 2: return am_u16;
                case 4: return am_u32;
                case 8: return am_u64;
                default: break;
            }
        }
        return enif_make_tuple2(env, am_raw, enif_make_uint(env, fallback_sz));
    }

    if (btf_is_array(t)) {
        const struct btf_array *arr = btf_array(t);
        uint32_t nelems = arr->nelems;
        if (nelems == 0) {
            return enif_make_tuple2(env, am_raw, enif_make_uint(env, fallback_sz));
        }
        __u32 elem_base = btf_skip_mods_and_typedefs(btf, arr->type);
        const struct btf_type *et = (elem_base != 0) ? btf__type_by_id(btf, elem_base) : NULL;
        if (et != NULL && btf_is_int(et) && et->size == 1) {
            const char *ename = btf__name_by_offset(btf, et->name_off);
            uint32_t eenc = btf_int_encoding(et);
            if (ename != NULL && strcmp(ename, "char") == 0) {
                return enif_make_tuple2(env, am_string, enif_make_uint(env, nelems));
            }
            if (!(eenc & BTF_INT_BOOL) && !(eenc & BTF_INT_SIGNED)) {
                return enif_make_tuple2(env, am_bytes, enif_make_uint(env, nelems));
            }
        }
        __s64 elem_sz = btf__resolve_size(btf, arr->type);
        uint32_t esz = (elem_sz > 0 && elem_sz <= UINT32_MAX) ? (uint32_t)elem_sz : 0;
        ERL_NIF_TERM elem_term = btf_resolve_type(env, btf, arr->type, esz, depth + 1);
        const ERL_NIF_TERM *tup = NULL;
        int arity = 0;
        if (enif_get_tuple(env, elem_term, &arity, &tup) && arity == 2 &&
            enif_is_identical(tup[0], am_raw)) {
            return enif_make_tuple2(env, am_raw, enif_make_uint(env, fallback_sz));
        }
        return enif_make_tuple3(env, am_array, elem_term, enif_make_uint(env, nelems));
    }

    if (btf_is_enum(t) && t->size == 4) {
        return btf_kflag(t) ? am_i32 : am_u32;
    }

    return enif_make_tuple2(env, am_raw, enif_make_uint(env, fallback_sz));
}

static ERL_NIF_TERM nif_object_globals_info(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    ObjectRes *res = NULL;
    if (argc != 1 || !enif_get_resource(env, argv[0], object_res_type, (void **)&res)) {
        return enif_make_badarg(env);
    }

    enif_mutex_lock(res->lock);
    if (res->closed || res->obj == NULL) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_closed);
    }

    const struct btf *btf = bpf_object__btf(res->obj);
    if (btf == NULL) {
        enif_mutex_unlock(res->lock);
        return enif_make_tuple2(env, am_ok, enif_make_list(env, 0));
    }

    ERL_NIF_TERM acc = enif_make_list(env, 0);
    struct bpf_map *m = NULL;
    bpf_object__for_each_map(m, res->obj) {
        if (!bpf_map__is_internal(m)) {
            continue;
        }
        const char *mname = bpf_map__name(m);
        __u32 val_tid = bpf_map__btf_value_type_id(m);
        if (val_tid == 0) {
            continue;
        }
        const struct btf_type *ds = btf__type_by_id(btf, val_tid);
        if (ds == NULL || !btf_is_datasec(ds)) {
            continue;
        }
        bool is_ro = (bpf_map__map_flags(m) & BPF_F_RDONLY_PROG) != 0;
        ERL_NIF_TERM mname_term = make_binary_from_cstr(env, mname);
        ERL_NIF_TERM ro_term = is_ro ? am_true : am_false;

        __u16 vlen = btf_vlen(ds);
        const struct btf_var_secinfo *vsi = btf_var_secinfos(ds);
        for (__u16 i = 0; i < vlen; i++) {
            const struct btf_type *vt = btf__type_by_id(btf, vsi[i].type);
            if (vt == NULL || !btf_is_var(vt)) {
                continue;
            }
            const char *vname = btf__name_by_offset(btf, vt->name_off);
            if (vname == NULL || vname[0] == '\0' || vname[0] == '.') {
                continue;
            }
            ERL_NIF_TERM type_term = btf_resolve_type(env, btf, vt->type, vsi[i].size, 0);
            ERL_NIF_TERM entry = enif_make_new_map(env);
            enif_make_map_put(env, entry, am_name, make_binary_from_cstr(env, vname), &entry);
            enif_make_map_put(env, entry, am_map_name, mname_term, &entry);
            enif_make_map_put(env, entry, am_offset, enif_make_uint(env, vsi[i].offset), &entry);
            enif_make_map_put(env, entry, am_size, enif_make_uint(env, vsi[i].size), &entry);
            enif_make_map_put(env, entry, am_type, type_term, &entry);
            enif_make_map_put(env, entry, am_readonly, ro_term, &entry);
            acc = enif_make_list_cell(env, entry, acc);
        }
    }

    enif_mutex_unlock(res->lock);
    ERL_NIF_TERM ordered;
    enif_make_reverse_list(env, acc, &ordered);
    return enif_make_tuple2(env, am_ok, ordered);
}

static ERL_NIF_TERM nif_map_initial_value(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    ObjectRes *res = NULL;
    char map_name[128];
    if (argc != 2 ||
        !enif_get_resource(env, argv[0], object_res_type, (void **)&res) ||
        !inspect_cstr_binary(env, argv[1], map_name, sizeof(map_name))) {
        return enif_make_badarg(env);
    }

    enif_mutex_lock(res->lock);
    if (res->closed || res->obj == NULL) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_closed);
    }
    struct bpf_map *m = bpf_object__find_map_by_name(res->obj, map_name);
    if (m == NULL) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_not_found);
    }
    size_t psize = 0;
    const void *data = bpf_map__initial_value(m, &psize);
    if (data == NULL) {
        enif_mutex_unlock(res->lock);
        return make_errno_error(env, EINVAL);
    }
    ERL_NIF_TERM bin_term = make_binary_from_bytes(env, data, psize);
    enif_mutex_unlock(res->lock);
    return enif_make_tuple2(env, am_ok, bin_term);
}

static ERL_NIF_TERM nif_map_set_initial_value(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    ObjectRes *res = NULL;
    char map_name[128];
    ErlNifBinary data_bin;
    if (argc != 3 ||
        !enif_get_resource(env, argv[0], object_res_type, (void **)&res) ||
        !inspect_cstr_binary(env, argv[1], map_name, sizeof(map_name)) ||
        !enif_inspect_binary(env, argv[2], &data_bin)) {
        return enif_make_badarg(env);
    }

    enif_mutex_lock(res->lock);
    if (res->closed || res->obj == NULL) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_closed);
    }
    if (res->loaded) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_already_loaded);
    }
    struct bpf_map *m = bpf_object__find_map_by_name(res->obj, map_name);
    if (m == NULL) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_not_found);
    }
    int err = bpf_map__set_initial_value(m, data_bin.data, data_bin.size);
    enif_mutex_unlock(res->lock);

    if (err != 0) {
        return make_errno_error(env, -err);
    }
    return am_ok;
}

/* ==================== Program Attachment & Link Hot-Swap ==================== */

static ERL_NIF_TERM wrap_link_ex(ErlNifEnv *env, struct bpf_link *link, int saved_errno, int pinned) {
    if (link == NULL) {
        if (saved_errno == 0) {
            saved_errno = EINVAL;
        }
        return make_errno_error(env, saved_errno);
    }
    LinkRes *lres = (LinkRes *)enif_alloc_resource(link_res_type, sizeof(LinkRes));
    if (lres == NULL) {
        bpf_link__destroy(link);
        return make_errno_error(env, ENOMEM);
    }
    memset(lres, 0, sizeof(*lres));
    lres->raw_fd = -1;
    lres->lock = enif_mutex_create("refract_link");
    if (lres->lock == NULL) {
        bpf_link__destroy(link);
        enif_release_resource(lres);
        return make_errno_error(env, ENOMEM);
    }
    lres->link = link;
    lres->pinned = pinned;
    ERL_NIF_TERM lterm = enif_make_resource(env, lres);
    enif_release_resource(lres);
    return enif_make_tuple2(env, am_ok, lterm);
}

static ERL_NIF_TERM wrap_link(ErlNifEnv *env, struct bpf_link *link, int saved_errno) {
    return wrap_link_ex(env, link, saved_errno, 0);
}

static ERL_NIF_TERM wrap_raw_link_fd(ErlNifEnv *env, int link_fd, int pinned) {
    if (link_fd < 0) {
        return make_errno_error(env, -link_fd);
    }
    LinkRes *lres = (LinkRes *)enif_alloc_resource(link_res_type, sizeof(LinkRes));
    if (lres == NULL) {
        close(link_fd);
        return make_errno_error(env, ENOMEM);
    }
    memset(lres, 0, sizeof(*lres));
    lres->raw_fd = -1;
    lres->lock = enif_mutex_create("refract_link");
    if (lres->lock == NULL) {
        close(link_fd);
        enif_release_resource(lres);
        return make_errno_error(env, ENOMEM);
    }
    lres->raw_fd = link_fd;
    lres->pinned = pinned;
    ERL_NIF_TERM lterm = enif_make_resource(env, lres);
    enif_release_resource(lres);
    return enif_make_tuple2(env, am_ok, lterm);
}

static ERL_NIF_TERM nif_attach_xdp(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    ObjectRes *res = NULL;
    char prog_name[128];
    int ifindex = 0;
    if (argc != 3 ||
        !enif_get_resource(env, argv[0], object_res_type, (void **)&res) ||
        !inspect_cstr_binary(env, argv[1], prog_name, sizeof(prog_name)) ||
        !enif_get_int(env, argv[2], &ifindex) || ifindex <= 0) {
        return enif_make_badarg(env);
    }

    enif_mutex_lock(res->lock);
    if (res->closed || res->obj == NULL) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_closed);
    }
    if (!res->loaded) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_not_loaded);
    }
    struct bpf_program *prog = bpf_object__find_program_by_name(res->obj, prog_name);
    if (prog == NULL) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_not_found);
    }
    errno = 0;
    struct bpf_link *link = bpf_program__attach_xdp(prog, ifindex);
    int saved_errno = errno;
    enif_mutex_unlock(res->lock);

    return wrap_link(env, link, saved_errno);
}

static ERL_NIF_TERM nif_attach_xdp_opts(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    ObjectRes *res = NULL;
    char prog_name[128];
    int ifindex = 0;
    if (argc != 4 ||
        !enif_get_resource(env, argv[0], object_res_type, (void **)&res) ||
        !inspect_cstr_binary(env, argv[1], prog_name, sizeof(prog_name)) ||
        !enif_get_int(env, argv[2], &ifindex) || ifindex <= 0) {
        return enif_make_badarg(env);
    }

    uint32_t xdp_flags = 0;
    unsigned int raw_flags = 0;
    if (enif_is_identical(argv[3], am_default)) {
        xdp_flags = 0;
    } else if (enif_is_identical(argv[3], am_native)) {
        xdp_flags = XDP_FLAGS_DRV_MODE;
    } else if (enif_is_identical(argv[3], am_generic)) {
        xdp_flags = XDP_FLAGS_SKB_MODE;
    } else if (enif_is_identical(argv[3], am_hw)) {
        xdp_flags = XDP_FLAGS_HW_MODE;
    } else if (enif_get_uint(env, argv[3], &raw_flags)) {
        if ((raw_flags & ~XDP_FLAGS_MODES) != 0) {
            return make_errno_error(env, EINVAL);
        }
        uint32_t mode_bits = raw_flags & XDP_FLAGS_MODES;
        if ((mode_bits & (mode_bits - 1u)) != 0) {
            return make_errno_error(env, EINVAL);
        }
        xdp_flags = raw_flags;
    } else {
        return enif_make_badarg(env);
    }

    enif_mutex_lock(res->lock);
    if (res->closed || res->obj == NULL) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_closed);
    }
    if (!res->loaded) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_not_loaded);
    }
    struct bpf_program *prog = bpf_object__find_program_by_name(res->obj, prog_name);
    if (prog == NULL) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_not_found);
    }
    int prog_fd = bpf_program__fd(prog);
    if (prog_fd < 0) {
        enif_mutex_unlock(res->lock);
        return make_errno_error(env, EBADF);
    }
    /*
     * BPF_LINK_CREATE with BPF_XDP is strictly exclusive in Linux net/core/dev.c
     * (returns -EBUSY if another XDP program or bpf_link is attached) and accepts
     * only XDP_FLAGS_MODES bits (DRV/SKB/HW or 0).
     */
    LIBBPF_OPTS(bpf_link_create_opts, opts, .flags = xdp_flags);
    int link_fd = bpf_link_create(prog_fd, ifindex, BPF_XDP, &opts);
    enif_mutex_unlock(res->lock);

    return wrap_raw_link_fd(env, link_fd, 0);
}

static ERL_NIF_TERM nif_attach_tcx(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    ObjectRes *res = NULL;
    char prog_name[128];
    int ifindex = 0;
    if (argc != 4 ||
        !enif_get_resource(env, argv[0], object_res_type, (void **)&res) ||
        !inspect_cstr_binary(env, argv[1], prog_name, sizeof(prog_name)) ||
        !enif_get_int(env, argv[2], &ifindex) || ifindex <= 0) {
        return enif_make_badarg(env);
    }

    enum bpf_attach_type attach_type;
    if (enif_is_identical(argv[3], am_ingress)) {
        attach_type = BPF_TCX_INGRESS;
    } else if (enif_is_identical(argv[3], am_egress)) {
        attach_type = BPF_TCX_EGRESS;
    } else {
        return enif_make_badarg(env);
    }

    enif_mutex_lock(res->lock);
    if (res->closed || res->obj == NULL) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_closed);
    }
    if (!res->loaded) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_not_loaded);
    }
    struct bpf_program *prog = bpf_object__find_program_by_name(res->obj, prog_name);
    if (prog == NULL) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_not_found);
    }
    bpf_program__set_expected_attach_type(prog, attach_type);
    LIBBPF_OPTS(bpf_tcx_opts, opts);
    errno = 0;
    struct bpf_link *link = bpf_program__attach_tcx(prog, ifindex, &opts);
    int saved_errno = errno;
    enif_mutex_unlock(res->lock);

    return wrap_link(env, link, saved_errno);
}

static ERL_NIF_TERM nif_attach_tcx_opts(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    ObjectRes *res = NULL;
    char prog_name[128];
    int ifindex = 0;
    if (argc != 6 ||
        !enif_get_resource(env, argv[0], object_res_type, (void **)&res) ||
        !inspect_cstr_binary(env, argv[1], prog_name, sizeof(prog_name)) ||
        !enif_get_int(env, argv[2], &ifindex) || ifindex <= 0) {
        return enif_make_badarg(env);
    }

    enum bpf_attach_type attach_type;
    if (enif_is_identical(argv[3], am_ingress)) {
        attach_type = BPF_TCX_INGRESS;
    } else if (enif_is_identical(argv[3], am_egress)) {
        attach_type = BPF_TCX_EGRESS;
    } else {
        return enif_make_badarg(env);
    }

    __u32 flags = 0;
    int need_relative = 0;
    if (enif_is_identical(argv[4], am_first)) {
        flags = BPF_F_BEFORE;
    } else if (enif_is_identical(argv[4], am_last)) {
        flags = BPF_F_AFTER;
    } else if (enif_is_identical(argv[4], am_before)) {
        flags = BPF_F_BEFORE;
        need_relative = 1;
    } else if (enif_is_identical(argv[4], am_after)) {
        flags = BPF_F_AFTER;
        need_relative = 1;
    } else {
        return enif_make_badarg(env);
    }

    LinkRes *rel_lres = NULL;
    int rel_fd_int = 0;
    if (!need_relative) {
        if (!enif_is_identical(argv[5], am_nil)) {
            int zero = -1;
            if (!enif_get_int(env, argv[5], &zero) || zero != 0) {
                return enif_make_badarg(env);
            }
        }
    } else {
        if (enif_get_resource(env, argv[5], link_res_type, (void **)&rel_lres)) {
            /* Lock rel_lres below before res->lock to match lres->ores order */
        } else if (enif_get_int(env, argv[5], &rel_fd_int)) {
            if (rel_fd_int <= 0) {
                return make_errno_error(env, EBADF);
            }
            if (fd_is_bpf_link(rel_fd_int)) {
                flags |= BPF_F_LINK;
            }
        } else {
            return enif_make_badarg(env);
        }
    }

    __u32 relative_fd = 0;
    if (rel_lres != NULL) {
        enif_mutex_lock(rel_lres->lock);
        if (!link_is_open_locked(rel_lres)) {
            enif_mutex_unlock(rel_lres->lock);
            return make_error(env, am_closed);
        }
        int rfd = link_get_fd_locked(rel_lres);
        if (rfd < 0) {
            enif_mutex_unlock(rel_lres->lock);
            return make_errno_error(env, EBADF);
        }
        flags |= BPF_F_LINK;
        relative_fd = (__u32)rfd;
    } else if (need_relative) {
        relative_fd = (__u32)rel_fd_int;
    }

    enif_mutex_lock(res->lock);
    if (res->closed || res->obj == NULL) {
        enif_mutex_unlock(res->lock);
        if (rel_lres != NULL) {
            enif_mutex_unlock(rel_lres->lock);
        }
        return make_error(env, am_closed);
    }
    if (!res->loaded) {
        enif_mutex_unlock(res->lock);
        if (rel_lres != NULL) {
            enif_mutex_unlock(rel_lres->lock);
        }
        return make_error(env, am_not_loaded);
    }
    struct bpf_program *prog = bpf_object__find_program_by_name(res->obj, prog_name);
    if (prog == NULL) {
        enif_mutex_unlock(res->lock);
        if (rel_lres != NULL) {
            enif_mutex_unlock(rel_lres->lock);
        }
        return make_error(env, am_not_found);
    }
    bpf_program__set_expected_attach_type(prog, attach_type);
    LIBBPF_OPTS(bpf_tcx_opts, opts,
        .flags = flags,
        .relative_fd = relative_fd
    );
    errno = 0;
    struct bpf_link *link = bpf_program__attach_tcx(prog, ifindex, &opts);
    int saved_errno = errno;
    enif_mutex_unlock(res->lock);
    if (rel_lres != NULL) {
        enif_mutex_unlock(rel_lres->lock);
    }

    return wrap_link(env, link, saved_errno);
}

static ERL_NIF_TERM nif_attach_tracepoint(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    ObjectRes *res = NULL;
    char prog_name[128];
    char category[128];
    char tp_name[128];
    if (argc != 4 ||
        !enif_get_resource(env, argv[0], object_res_type, (void **)&res) ||
        !inspect_cstr_binary(env, argv[1], prog_name, sizeof(prog_name)) ||
        !inspect_cstr_binary(env, argv[2], category, sizeof(category)) ||
        !inspect_cstr_binary(env, argv[3], tp_name, sizeof(tp_name))) {
        return enif_make_badarg(env);
    }

    enif_mutex_lock(res->lock);
    if (res->closed || res->obj == NULL) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_closed);
    }
    if (!res->loaded) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_not_loaded);
    }
    struct bpf_program *prog = bpf_object__find_program_by_name(res->obj, prog_name);
    if (prog == NULL) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_not_found);
    }
    errno = 0;
    struct bpf_link *link = bpf_program__attach_tracepoint(prog, category, tp_name);
    int saved_errno = errno;
    enif_mutex_unlock(res->lock);

    return wrap_link(env, link, saved_errno);
}

static ERL_NIF_TERM nif_attach_cgroup(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    ObjectRes *res = NULL;
    char prog_name[128];
    char cgroup_path[PATH_MAX];
    if (argc != 3 ||
        !enif_get_resource(env, argv[0], object_res_type, (void **)&res) ||
        !inspect_cstr_binary(env, argv[1], prog_name, sizeof(prog_name)) ||
        !inspect_cstr_binary(env, argv[2], cgroup_path, sizeof(cgroup_path)) ||
        cgroup_path[0] == '\0') {
        return enif_make_badarg(env);
    }

    int cgroup_fd = open(cgroup_path, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (cgroup_fd < 0) {
        return make_errno_error(env, errno);
    }

    enif_mutex_lock(res->lock);
    if (res->closed || res->obj == NULL) {
        enif_mutex_unlock(res->lock);
        close(cgroup_fd);
        return make_error(env, am_closed);
    }
    if (!res->loaded) {
        enif_mutex_unlock(res->lock);
        close(cgroup_fd);
        return make_error(env, am_not_loaded);
    }
    struct bpf_program *prog = bpf_object__find_program_by_name(res->obj, prog_name);
    if (prog == NULL) {
        enif_mutex_unlock(res->lock);
        close(cgroup_fd);
        return make_error(env, am_not_found);
    }
    errno = 0;
    struct bpf_link *link = bpf_program__attach_cgroup(prog, cgroup_fd);
    int saved_errno = errno;
    close(cgroup_fd);
    enif_mutex_unlock(res->lock);

    return wrap_link(env, link, saved_errno);
}

static ERL_NIF_TERM nif_attach_auto(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    ObjectRes *res = NULL;
    char prog_name[128];
    if (argc != 2 ||
        !enif_get_resource(env, argv[0], object_res_type, (void **)&res) ||
        !inspect_cstr_binary(env, argv[1], prog_name, sizeof(prog_name))) {
        return enif_make_badarg(env);
    }

    enif_mutex_lock(res->lock);
    if (res->closed || res->obj == NULL) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_closed);
    }
    if (!res->loaded) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_not_loaded);
    }
    struct bpf_program *prog = bpf_object__find_program_by_name(res->obj, prog_name);
    if (prog == NULL) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_not_found);
    }
    errno = 0;
    struct bpf_link *link = bpf_program__attach(prog);
    int saved_errno = errno;
    enif_mutex_unlock(res->lock);

    return wrap_link(env, link, saved_errno);
}

static ERL_NIF_TERM nif_attach_kprobe(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    ObjectRes *res = NULL;
    char prog_name[128];
    char func_name[256];
    if (argc != 4 ||
        !enif_get_resource(env, argv[0], object_res_type, (void **)&res) ||
        !inspect_cstr_binary(env, argv[1], prog_name, sizeof(prog_name)) ||
        !inspect_cstr_binary(env, argv[2], func_name, sizeof(func_name)) ||
        func_name[0] == '\0' ||
        !enif_is_map(env, argv[3])) {
        return enif_make_badarg(env);
    }

    bool retprobe = false;
    unsigned long offset = 0;
    ErlNifUInt64 bpf_cookie = 0;
    ERL_NIF_TERM val;

    if (enif_get_map_value(env, argv[3], am_retprobe, &val)) {
        if (enif_is_identical(val, am_true)) {
            retprobe = true;
        } else if (!enif_is_identical(val, am_false)) {
            return enif_make_badarg(env);
        }
    }
    if (enif_get_map_value(env, argv[3], am_offset, &val)) {
        if (!enif_get_ulong(env, val, &offset)) {
            return enif_make_badarg(env);
        }
    }
    if (enif_get_map_value(env, argv[3], am_bpf_cookie, &val)) {
        if (!enif_get_uint64(env, val, &bpf_cookie)) {
            return enif_make_badarg(env);
        }
    }

    enif_mutex_lock(res->lock);
    if (res->closed || res->obj == NULL) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_closed);
    }
    if (!res->loaded) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_not_loaded);
    }
    struct bpf_program *prog = bpf_object__find_program_by_name(res->obj, prog_name);
    if (prog == NULL) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_not_found);
    }
    LIBBPF_OPTS(bpf_kprobe_opts, kopts,
        .retprobe = retprobe,
        .offset = (size_t)offset,
        .bpf_cookie = (__u64)bpf_cookie
    );
    errno = 0;
    struct bpf_link *link = bpf_program__attach_kprobe_opts(prog, func_name, &kopts);
    int saved_errno = errno;
    enif_mutex_unlock(res->lock);

    return wrap_link(env, link, saved_errno);
}

static ERL_NIF_TERM nif_attach_uprobe(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    ObjectRes *res = NULL;
    char prog_name[128];
    int pid = -1;
    char binary_path[PATH_MAX];
    if (argc != 5 ||
        !enif_get_resource(env, argv[0], object_res_type, (void **)&res) ||
        !inspect_cstr_binary(env, argv[1], prog_name, sizeof(prog_name)) ||
        !enif_get_int(env, argv[2], &pid) ||
        pid < -1 ||
        !inspect_cstr_binary(env, argv[3], binary_path, sizeof(binary_path)) ||
        binary_path[0] == '\0' ||
        !enif_is_map(env, argv[4])) {
        return enif_make_badarg(env);
    }

    bool retprobe = false;
    bool has_func_name = false;
    char func_name[256] = {0};
    unsigned long func_offset = 0;
    unsigned long ref_ctr_offset = 0;
    ErlNifUInt64 bpf_cookie = 0;
    ERL_NIF_TERM val;

    if (enif_get_map_value(env, argv[4], am_retprobe, &val)) {
        if (enif_is_identical(val, am_true)) {
            retprobe = true;
        } else if (!enif_is_identical(val, am_false)) {
            return enif_make_badarg(env);
        }
    }
    if (enif_get_map_value(env, argv[4], am_func_name, &val)) {
        if (!enif_is_identical(val, am_nil)) {
            if (!inspect_cstr_binary(env, val, func_name, sizeof(func_name)) ||
                func_name[0] == '\0') {
                return enif_make_badarg(env);
            }
            has_func_name = true;
        }
    }
    if (enif_get_map_value(env, argv[4], am_func_offset, &val)) {
        if (!enif_get_ulong(env, val, &func_offset)) {
            return enif_make_badarg(env);
        }
    }
    if (enif_get_map_value(env, argv[4], am_ref_ctr_offset, &val)) {
        if (!enif_get_ulong(env, val, &ref_ctr_offset)) {
            return enif_make_badarg(env);
        }
    }
    if (enif_get_map_value(env, argv[4], am_bpf_cookie, &val)) {
        if (!enif_get_uint64(env, val, &bpf_cookie)) {
            return enif_make_badarg(env);
        }
    }

    enif_mutex_lock(res->lock);
    if (res->closed || res->obj == NULL) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_closed);
    }
    if (!res->loaded) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_not_loaded);
    }
    struct bpf_program *prog = bpf_object__find_program_by_name(res->obj, prog_name);
    if (prog == NULL) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_not_found);
    }
    LIBBPF_OPTS(bpf_uprobe_opts, uopts,
        .retprobe = retprobe,
        .ref_ctr_offset = (size_t)ref_ctr_offset,
        .bpf_cookie = (__u64)bpf_cookie,
        .func_name = has_func_name ? func_name : NULL
    );
    errno = 0;
    struct bpf_link *link = bpf_program__attach_uprobe_opts(
        prog, (pid_t)pid, binary_path, (size_t)func_offset, &uopts);
    int saved_errno = errno;
    enif_mutex_unlock(res->lock);

    return wrap_link(env, link, saved_errno);
}

static ERL_NIF_TERM nif_attach_raw_tracepoint(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    ObjectRes *res = NULL;
    char prog_name[128];
    char tp_name[256];
    if (argc != 3 ||
        !enif_get_resource(env, argv[0], object_res_type, (void **)&res) ||
        !inspect_cstr_binary(env, argv[1], prog_name, sizeof(prog_name)) ||
        !inspect_cstr_binary(env, argv[2], tp_name, sizeof(tp_name)) ||
        tp_name[0] == '\0') {
        return enif_make_badarg(env);
    }

    enif_mutex_lock(res->lock);
    if (res->closed || res->obj == NULL) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_closed);
    }
    if (!res->loaded) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_not_loaded);
    }
    struct bpf_program *prog = bpf_object__find_program_by_name(res->obj, prog_name);
    if (prog == NULL) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_not_found);
    }
    errno = 0;
    struct bpf_link *link = bpf_program__attach_raw_tracepoint(prog, tp_name);
    int saved_errno = errno;
    enif_mutex_unlock(res->lock);

    return wrap_link(env, link, saved_errno);
}

static ERL_NIF_TERM nif_link_read_iter(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    LinkRes *lres = NULL;
    unsigned long max_bytes = DEFAULT_ITER_READ_BYTES;
    if (argc != 2 ||
        !enif_get_resource(env, argv[0], link_res_type, (void **)&lres) ||
        !enif_get_ulong(env, argv[1], &max_bytes) ||
        max_bytes == 0 ||
        max_bytes > MAX_ITER_READ_BYTES) {
        return enif_make_badarg(env);
    }

    enif_mutex_lock(lres->lock);
    if (!link_is_open_locked(lres)) {
        enif_mutex_unlock(lres->lock);
        return make_error(env, am_closed);
    }
    int link_fd = link_get_fd_locked(lres);
    if (link_fd < 0) {
        enif_mutex_unlock(lres->lock);
        return make_errno_error(env, EBADF);
    }
    int iter_fd = bpf_iter_create(link_fd);
    enif_mutex_unlock(lres->lock);

    if (iter_fd < 0) {
        return make_errno_error(env, -iter_fd);
    }

    size_t cap = (max_bytes < 4096u) ? (size_t)max_bytes : 4096u;
    size_t len = 0;
    unsigned char *buf = (unsigned char *)malloc(cap);
    if (buf == NULL) {
        close(iter_fd);
        return make_errno_error(env, ENOMEM);
    }

    int read_err = 0;
    while (len < (size_t)max_bytes) {
        if (len == cap) {
            size_t new_cap = cap * 2u;
            if (new_cap < cap || new_cap > (size_t)max_bytes) {
                new_cap = (size_t)max_bytes;
            }
            unsigned char *nb = (unsigned char *)realloc(buf, new_cap);
            if (nb == NULL) {
                read_err = ENOMEM;
                break;
            }
            buf = nb;
            cap = new_cap;
        }
        size_t chunk = cap - len;
        ssize_t n = read(iter_fd, buf + len, chunk);
        if (n == 0) {
            break;
        }
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            read_err = errno;
            break;
        }
        len += (size_t)n;
    }

    close(iter_fd);
    if (read_err != 0) {
        free(buf);
        return make_errno_error(env, read_err);
    }

    ERL_NIF_TERM out_bin = make_binary_from_bytes(env, buf, len);
    free(buf);
    return enif_make_tuple2(env, am_ok, out_bin);
}

static ERL_NIF_TERM nif_link_update_program(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    LinkRes *lres = NULL;
    ObjectRes *ores = NULL;
    char prog_name[128];
    if (argc != 3 ||
        !enif_get_resource(env, argv[0], link_res_type, (void **)&lres) ||
        !enif_get_resource(env, argv[1], object_res_type, (void **)&ores) ||
        !inspect_cstr_binary(env, argv[2], prog_name, sizeof(prog_name))) {
        return enif_make_badarg(env);
    }

    enif_mutex_lock(lres->lock);
    if (!link_is_open_locked(lres)) {
        enif_mutex_unlock(lres->lock);
        return make_error(env, am_closed);
    }
    enif_mutex_lock(ores->lock);
    if (ores->closed || ores->obj == NULL) {
        enif_mutex_unlock(ores->lock);
        enif_mutex_unlock(lres->lock);
        return make_error(env, am_closed);
    }
    if (!ores->loaded) {
        enif_mutex_unlock(ores->lock);
        enif_mutex_unlock(lres->lock);
        return make_error(env, am_not_loaded);
    }
    struct bpf_program *new_prog = bpf_object__find_program_by_name(ores->obj, prog_name);
    if (new_prog == NULL) {
        enif_mutex_unlock(ores->lock);
        enif_mutex_unlock(lres->lock);
        return make_error(env, am_not_found);
    }
    int err = 0;
    if (lres->link != NULL) {
        err = bpf_link__update_program(lres->link, new_prog);
    } else {
        int new_fd = bpf_program__fd(new_prog);
        if (new_fd < 0) {
            err = -EBADF;
        } else {
            err = bpf_link_update(lres->raw_fd, new_fd, NULL);
        }
    }
    enif_mutex_unlock(ores->lock);
    enif_mutex_unlock(lres->lock);

    if (err != 0) {
        return make_errno_error(env, -err);
    }
    return am_ok;
}

static ERL_NIF_TERM nif_link_destroy(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    LinkRes *lres = NULL;
    if (argc != 1 || !enif_get_resource(env, argv[0], link_res_type, (void **)&lres)) {
        return enif_make_badarg(env);
    }
    enif_mutex_lock(lres->lock);
    if (!link_is_open_locked(lres)) {
        enif_mutex_unlock(lres->lock);
        return am_ok;
    }
    int err = 0;
    if (lres->link != NULL) {
        struct bpf_link *link = lres->link;
        int pinned = lres->pinned;
        lres->link = NULL;
        lres->pinned = 0;
        if (pinned && bpf_link__fd(link) < 0) {
            bpf_link__disconnect(link);
        }
        err = bpf_link__destroy(link);
    } else {
        int fd = lres->raw_fd;
        lres->raw_fd = -1;
        lres->pinned = 0;
        if (lres->raw_pin_path != NULL) {
            free(lres->raw_pin_path);
            lres->raw_pin_path = NULL;
        }
        if (fd >= 0 && close(fd) != 0) {
            err = -errno;
        }
    }
    enif_mutex_unlock(lres->lock);

    if (err != 0) {
        return make_errno_error(env, -err);
    }
    return am_ok;
}

static ERL_NIF_TERM nif_link_pin(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    LinkRes *lres = NULL;
    char path[PIN_PATH_MAX];
    if (argc != 2 ||
        !enif_get_resource(env, argv[0], link_res_type, (void **)&lres) ||
        !inspect_cstr_binary(env, argv[1], path, sizeof(path)) ||
        path[0] == '\0') {
        return enif_make_badarg(env);
    }

    enif_mutex_lock(lres->lock);
    if (!link_is_open_locked(lres)) {
        enif_mutex_unlock(lres->lock);
        return make_error(env, am_closed);
    }
    int err = 0;
    if (lres->link != NULL) {
        err = bpf_link__pin(lres->link, path);
        if (err == 0) {
            lres->pinned = 1;
        }
    } else {
        if (lres->raw_pin_path != NULL) {
            enif_mutex_unlock(lres->lock);
            return make_errno_error(env, EINVAL);
        }
        char *dup = strdup(path);
        if (dup == NULL) {
            enif_mutex_unlock(lres->lock);
            return make_errno_error(env, ENOMEM);
        }
        err = bpf_obj_pin(lres->raw_fd, path);
        if (err == 0) {
            lres->raw_pin_path = dup;
            lres->pinned = 1;
        } else {
            free(dup);
        }
    }
    enif_mutex_unlock(lres->lock);

    if (err != 0) {
        return make_errno_error(env, -err);
    }
    return am_ok;
}

static ERL_NIF_TERM nif_link_unpin(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    LinkRes *lres = NULL;
    char path[PIN_PATH_MAX];
    int has_path = 0;
    if (argc != 2 || !enif_get_resource(env, argv[0], link_res_type, (void **)&lres)) {
        return enif_make_badarg(env);
    }
    if (!enif_is_identical(argv[1], am_nil)) {
        if (!inspect_cstr_binary(env, argv[1], path, sizeof(path)) || path[0] == '\0') {
            return enif_make_badarg(env);
        }
        has_path = 1;
    }

    enif_mutex_lock(lres->lock);
    if (!link_is_open_locked(lres)) {
        enif_mutex_unlock(lres->lock);
        return make_error(env, am_closed);
    }

    int err = 0;
    if (lres->link != NULL) {
        const char *cur_pin = bpf_link__pin_path(lres->link);
        if (!has_path) {
            err = bpf_link__unpin(lres->link);
        } else if (cur_pin != NULL) {
            if (strcmp(cur_pin, path) != 0) {
                enif_mutex_unlock(lres->lock);
                return make_errno_error(env, EINVAL);
            }
            err = bpf_link__unpin(lres->link);
        } else {
            if (unlink(path) != 0) {
                err = -errno;
            }
        }
        if (err == 0) {
            lres->pinned = 0;
        }
    } else {
        if (!has_path) {
            if (lres->raw_pin_path == NULL) {
                enif_mutex_unlock(lres->lock);
                return make_errno_error(env, EINVAL);
            }
            if (unlink(lres->raw_pin_path) != 0) {
                err = -errno;
            }
        } else {
            if (lres->raw_pin_path != NULL && strcmp(lres->raw_pin_path, path) != 0) {
                enif_mutex_unlock(lres->lock);
                return make_errno_error(env, EINVAL);
            }
            if (unlink(path) != 0) {
                err = -errno;
            }
        }
        if (err == 0) {
            if (lres->raw_pin_path != NULL) {
                free(lres->raw_pin_path);
                lres->raw_pin_path = NULL;
            }
            lres->pinned = 0;
        }
    }
    enif_mutex_unlock(lres->lock);

    if (err != 0) {
        return make_errno_error(env, -err);
    }
    return am_ok;
}

static ERL_NIF_TERM nif_link_open_pinned(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    char path[PIN_PATH_MAX];
    if (argc != 1 || !inspect_cstr_binary(env, argv[0], path, sizeof(path)) || path[0] == '\0') {
        return enif_make_badarg(env);
    }

    errno = 0;
    struct bpf_link *link = bpf_link__open(path);
    int saved_errno = errno;
    if (link == NULL) {
        if (saved_errno == 0) {
            saved_errno = EINVAL;
        }
        return make_errno_error(env, saved_errno);
    }

    int fd = bpf_link__fd(link);
    if (fd >= 0 && !fd_matches_anon_inode(fd, "anon_inode:bpf-link")) {
        bpf_link__destroy(link);
        return make_errno_error(env, EINVAL);
    }

    return wrap_link_ex(env, link, 0, 1);
}

static ERL_NIF_TERM nif_link_pin_path(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    LinkRes *lres = NULL;
    if (argc != 1 || !enif_get_resource(env, argv[0], link_res_type, (void **)&lres)) {
        return enif_make_badarg(env);
    }
    enif_mutex_lock(lres->lock);
    if (!link_is_open_locked(lres)) {
        enif_mutex_unlock(lres->lock);
        return make_error(env, am_closed);
    }
    const char *p = (lres->link != NULL) ? bpf_link__pin_path(lres->link) : lres->raw_pin_path;
    ERL_NIF_TERM val = (p != NULL) ? make_binary_from_cstr(env, p) : am_nil;
    enif_mutex_unlock(lres->lock);
    return enif_make_tuple2(env, am_ok, val);
}

/* ==================== Map Operations ==================== */

static int resolve_loaded_map(ObjectRes *res, const char *name, struct bpf_map **out_map, int *out_fd) {
    if (res->closed || res->obj == NULL) {
        return -1;
    }
    if (!res->loaded) {
        return -2;
    }
    struct bpf_map *m = bpf_object__find_map_by_name(res->obj, name);
    if (m == NULL) {
        return -3;
    }
    int fd = bpf_map__fd(m);
    if (fd < 0) {
        return -4;
    }
    *out_map = m;
    *out_fd = fd;
    return 0;
}

static ERL_NIF_TERM map_resolve_error(ErlNifEnv *env, int code) {
    switch (code) {
        case -1: return make_error(env, am_closed);
        case -2: return make_error(env, am_not_loaded);
        case -3: return make_error(env, am_not_found);
        default: return make_errno_error(env, EBADF);
    }
}

static ERL_NIF_TERM build_map_info_term(ErlNifEnv *env, const struct bpf_map_info *info) {
    ERL_NIF_TERM out = enif_make_new_map(env);
    enif_make_map_put(env, out, am_id, enif_make_uint(env, info->id), &out);
    enif_make_map_put(env, out, am_type, map_type_to_atom(env, info->type), &out);
    enif_make_map_put(env, out, am_type_id, enif_make_uint(env, info->type), &out);
    enif_make_map_put(env, out, am_key_size, enif_make_uint(env, info->key_size), &out);
    enif_make_map_put(env, out, am_value_size, enif_make_uint(env, info->value_size), &out);
    enif_make_map_put(env, out, am_max_entries, enif_make_uint(env, info->max_entries), &out);
    enif_make_map_put(env, out, am_name, make_binary_from_cstr(env, info->name), &out);
    return enif_make_tuple2(env, am_ok, out);
}

static ERL_NIF_TERM map_lookup_percpu_fd(
    ErlNifEnv *env,
    int fd,
    uint32_t mtype,
    uint32_t ksz,
    uint32_t vsz,
    const ErlNifBinary *key_bin,
    int sum_u64
) {
    if (!is_percpu_map_type(mtype)) {
        return make_errno_error(env, EINVAL);
    }
    if (key_bin->size != ksz || vsz == 0) {
        return make_error(env, am_bad_size);
    }
    if (sum_u64 && vsz != sizeof(uint64_t)) {
        return make_error(env, am_bad_size);
    }
    int ncpus = libbpf_num_possible_cpus();
    if (ncpus <= 0) {
        return make_errno_error(env, ncpus < 0 ? -ncpus : EINVAL);
    }
    size_t stride = ((size_t)vsz + 7u) & ~7u;
    if (stride == 0 || (size_t)ncpus > SIZE_MAX / stride) {
        return make_errno_error(env, ENOMEM);
    }
    size_t total_sz = stride * (size_t)ncpus;

    unsigned char stack_buf[PERCPU_STACK_BUF_SIZE];
    unsigned char *buf = (total_sz <= sizeof(stack_buf))
                             ? stack_buf
                             : (unsigned char *)calloc(1, total_sz);
    if (buf == NULL) {
        return make_errno_error(env, ENOMEM);
    }
    if (buf == stack_buf) {
        memset(buf, 0, total_sz);
    }

    int err = bpf_map_lookup_elem(fd, key_bin->data, buf);
    if (err != 0) {
        if (buf != stack_buf) {
            free(buf);
        }
        if (err == -ENOENT) {
            return am_not_found;
        }
        return make_errno_error(env, -err);
    }

    ERL_NIF_TERM result;
    if (sum_u64) {
        uint64_t total = 0;
        for (int i = 0; i < ncpus; i++) {
            uint64_t v = 0;
            memcpy(&v, buf + (size_t)i * stride, sizeof(uint64_t));
            total += v;
        }
        result = enif_make_tuple2(env, am_ok, enif_make_uint64(env, total));
    } else {
        ERL_NIF_TERM list = enif_make_list(env, 0);
        for (int i = ncpus; i > 0; i--) {
            ERL_NIF_TERM elem = make_binary_from_bytes(env, buf + (size_t)(i - 1) * stride, vsz);
            list = enif_make_list_cell(env, elem, list);
        }
        result = enif_make_tuple2(env, am_ok, list);
    }

    if (buf != stack_buf) {
        free(buf);
    }
    return result;
}

static ERL_NIF_TERM map_update_percpu_fd(
    ErlNifEnv *env,
    int fd,
    uint32_t mtype,
    uint32_t ksz,
    uint32_t vsz,
    const ErlNifBinary *key_bin,
    ERL_NIF_TERM values_term,
    unsigned long flags
) {
    if (!is_percpu_map_type(mtype)) {
        return make_errno_error(env, EINVAL);
    }
    if (key_bin->size != ksz || vsz == 0) {
        return make_error(env, am_bad_size);
    }
    int ncpus = libbpf_num_possible_cpus();
    if (ncpus <= 0) {
        return make_errno_error(env, ncpus < 0 ? -ncpus : EINVAL);
    }
    size_t stride = ((size_t)vsz + 7u) & ~7u;
    if (stride == 0 || (size_t)ncpus > SIZE_MAX / stride) {
        return make_errno_error(env, ENOMEM);
    }
    size_t total_sz = stride * (size_t)ncpus;

    unsigned char stack_buf[PERCPU_STACK_BUF_SIZE];
    unsigned char *buf = (total_sz <= sizeof(stack_buf))
                             ? stack_buf
                             : (unsigned char *)calloc(1, total_sz);
    if (buf == NULL) {
        return make_errno_error(env, ENOMEM);
    }
    if (buf == stack_buf) {
        memset(buf, 0, total_sz);
    }

    ErlNifBinary single_bin;
    unsigned int list_len = 0;
    if (enif_inspect_binary(env, values_term, &single_bin)) {
        if (single_bin.size != vsz) {
            if (buf != stack_buf) {
                free(buf);
            }
            return make_error(env, am_bad_size);
        }
        for (int i = 0; i < ncpus; i++) {
            memcpy(buf + (size_t)i * stride, single_bin.data, vsz);
        }
    } else if (enif_get_list_length(env, values_term, &list_len)) {
        if (list_len != (unsigned int)ncpus) {
            if (buf != stack_buf) {
                free(buf);
            }
            return make_error(env, am_bad_size);
        }
        ERL_NIF_TERM cur = values_term;
        ERL_NIF_TERM head;
        ERL_NIF_TERM tail;
        for (int i = 0; i < ncpus; i++) {
            ErlNifBinary elem_bin;
            if (!enif_get_list_cell(env, cur, &head, &tail) ||
                !enif_inspect_binary(env, head, &elem_bin)) {
                if (buf != stack_buf) {
                    free(buf);
                }
                return enif_make_badarg(env);
            }
            if (elem_bin.size != vsz) {
                if (buf != stack_buf) {
                    free(buf);
                }
                return make_error(env, am_bad_size);
            }
            memcpy(buf + (size_t)i * stride, elem_bin.data, vsz);
            cur = tail;
        }
    } else {
        if (buf != stack_buf) {
            free(buf);
        }
        return enif_make_badarg(env);
    }

    int err = bpf_map_update_elem(fd, key_bin->data, buf, (__u64)flags);
    if (buf != stack_buf) {
        free(buf);
    }
    if (err != 0) {
        return make_errno_error(env, -err);
    }
    return am_ok;
}

static ERL_NIF_TERM nif_num_possible_cpus(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argv;
    if (argc != 0) {
        return enif_make_badarg(env);
    }
    int ncpus = libbpf_num_possible_cpus();
    if (ncpus <= 0) {
        return make_errno_error(env, ncpus < 0 ? -ncpus : EINVAL);
    }
    return enif_make_tuple2(env, am_ok, enif_make_int(env, ncpus));
}

static ERL_NIF_TERM nif_map_fd(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    ObjectRes *res = NULL;
    char map_name[128];
    if (argc != 2 ||
        !enif_get_resource(env, argv[0], object_res_type, (void **)&res) ||
        !inspect_cstr_binary(env, argv[1], map_name, sizeof(map_name))) {
        return enif_make_badarg(env);
    }

    enif_mutex_lock(res->lock);
    struct bpf_map *m = NULL;
    int fd = -1;
    int rc = resolve_loaded_map(res, map_name, &m, &fd);
    enif_mutex_unlock(res->lock);

    if (rc != 0) {
        return map_resolve_error(env, rc);
    }
    return enif_make_tuple2(env, am_ok, enif_make_int(env, fd));
}

static ERL_NIF_TERM nif_map_info(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    ObjectRes *res = NULL;
    char map_name[128];
    if (argc != 2 ||
        !enif_get_resource(env, argv[0], object_res_type, (void **)&res) ||
        !inspect_cstr_binary(env, argv[1], map_name, sizeof(map_name))) {
        return enif_make_badarg(env);
    }

    enif_mutex_lock(res->lock);
    struct bpf_map *m = NULL;
    int fd = -1;
    int rc = resolve_loaded_map(res, map_name, &m, &fd);
    if (rc != 0) {
        enif_mutex_unlock(res->lock);
        return map_resolve_error(env, rc);
    }
    struct bpf_map_info info;
    memset(&info, 0, sizeof(info));
    __u32 info_len = sizeof(info);
    int err = bpf_map_get_info_by_fd(fd, &info, &info_len);
    enif_mutex_unlock(res->lock);

    if (err != 0) {
        return make_errno_error(env, -err);
    }
    return build_map_info_term(env, &info);
}

static ERL_NIF_TERM nif_map_lookup(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    ObjectRes *res = NULL;
    char map_name[128];
    ErlNifBinary key_bin;
    if (argc != 3 ||
        !enif_get_resource(env, argv[0], object_res_type, (void **)&res) ||
        !inspect_cstr_binary(env, argv[1], map_name, sizeof(map_name)) ||
        !enif_inspect_binary(env, argv[2], &key_bin)) {
        return enif_make_badarg(env);
    }

    enif_mutex_lock(res->lock);
    struct bpf_map *m = NULL;
    int fd = -1;
    int rc = resolve_loaded_map(res, map_name, &m, &fd);
    if (rc != 0) {
        enif_mutex_unlock(res->lock);
        return map_resolve_error(env, rc);
    }
    uint32_t ksz = bpf_map__key_size(m);
    uint32_t vsz = bpf_map__value_size(m);
    uint32_t mtype = (uint32_t)bpf_map__type(m);
    if (key_bin.size != ksz || vsz == 0) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_bad_size);
    }
    size_t eff_vsz = effective_map_value_size(mtype, vsz);
    ERL_NIF_TERM val_term;
    unsigned char *val_dst = enif_make_new_binary(env, eff_vsz, &val_term);
    memset(val_dst, 0, eff_vsz);
    int err = bpf_map_lookup_elem(fd, key_bin.data, val_dst);
    enif_mutex_unlock(res->lock);

    if (err != 0) {
        return make_errno_error(env, -err);
    }
    return enif_make_tuple2(env, am_ok, val_term);
}

static ERL_NIF_TERM nif_map_update(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    ObjectRes *res = NULL;
    char map_name[128];
    ErlNifBinary key_bin;
    ErlNifBinary val_bin;
    unsigned long flags = 0;
    if (argc != 5 ||
        !enif_get_resource(env, argv[0], object_res_type, (void **)&res) ||
        !inspect_cstr_binary(env, argv[1], map_name, sizeof(map_name)) ||
        !enif_inspect_binary(env, argv[2], &key_bin) ||
        !enif_inspect_binary(env, argv[3], &val_bin) ||
        !enif_get_ulong(env, argv[4], &flags)) {
        return enif_make_badarg(env);
    }

    enif_mutex_lock(res->lock);
    struct bpf_map *m = NULL;
    int fd = -1;
    int rc = resolve_loaded_map(res, map_name, &m, &fd);
    if (rc != 0) {
        enif_mutex_unlock(res->lock);
        return map_resolve_error(env, rc);
    }
    uint32_t ksz = bpf_map__key_size(m);
    uint32_t vsz = bpf_map__value_size(m);
    uint32_t mtype = (uint32_t)bpf_map__type(m);
    size_t eff_vsz = effective_map_value_size(mtype, vsz);
    if (key_bin.size != ksz || val_bin.size != eff_vsz) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_bad_size);
    }
    int err = bpf_map_update_elem(fd, key_bin.data, val_bin.data, (__u64)flags);
    enif_mutex_unlock(res->lock);

    if (err != 0) {
        return make_errno_error(env, -err);
    }
    return am_ok;
}

static ERL_NIF_TERM nif_map_delete(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    ObjectRes *res = NULL;
    char map_name[128];
    ErlNifBinary key_bin;
    if (argc != 3 ||
        !enif_get_resource(env, argv[0], object_res_type, (void **)&res) ||
        !inspect_cstr_binary(env, argv[1], map_name, sizeof(map_name)) ||
        !enif_inspect_binary(env, argv[2], &key_bin)) {
        return enif_make_badarg(env);
    }

    enif_mutex_lock(res->lock);
    struct bpf_map *m = NULL;
    int fd = -1;
    int rc = resolve_loaded_map(res, map_name, &m, &fd);
    if (rc != 0) {
        enif_mutex_unlock(res->lock);
        return map_resolve_error(env, rc);
    }
    uint32_t ksz = bpf_map__key_size(m);
    if (key_bin.size != ksz) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_bad_size);
    }
    int err = bpf_map_delete_elem(fd, key_bin.data);
    enif_mutex_unlock(res->lock);

    if (err != 0) {
        return make_errno_error(env, -err);
    }
    return am_ok;
}

static ERL_NIF_TERM nif_map_lookup_percpu(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    ObjectRes *res = NULL;
    char map_name[128];
    ErlNifBinary key_bin;
    if (argc != 3 ||
        !enif_get_resource(env, argv[0], object_res_type, (void **)&res) ||
        !inspect_cstr_binary(env, argv[1], map_name, sizeof(map_name)) ||
        !enif_inspect_binary(env, argv[2], &key_bin)) {
        return enif_make_badarg(env);
    }

    enif_mutex_lock(res->lock);
    struct bpf_map *m = NULL;
    int fd = -1;
    int rc = resolve_loaded_map(res, map_name, &m, &fd);
    if (rc != 0) {
        enif_mutex_unlock(res->lock);
        return map_resolve_error(env, rc);
    }
    uint32_t ksz = bpf_map__key_size(m);
    uint32_t vsz = bpf_map__value_size(m);
    uint32_t mtype = (uint32_t)bpf_map__type(m);
    ERL_NIF_TERM out = map_lookup_percpu_fd(env, fd, mtype, ksz, vsz, &key_bin, 0);
    enif_mutex_unlock(res->lock);
    return out;
}

static ERL_NIF_TERM nif_map_lookup_percpu_sum_u64(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    ObjectRes *res = NULL;
    char map_name[128];
    ErlNifBinary key_bin;
    if (argc != 3 ||
        !enif_get_resource(env, argv[0], object_res_type, (void **)&res) ||
        !inspect_cstr_binary(env, argv[1], map_name, sizeof(map_name)) ||
        !enif_inspect_binary(env, argv[2], &key_bin)) {
        return enif_make_badarg(env);
    }

    enif_mutex_lock(res->lock);
    struct bpf_map *m = NULL;
    int fd = -1;
    int rc = resolve_loaded_map(res, map_name, &m, &fd);
    if (rc != 0) {
        enif_mutex_unlock(res->lock);
        return map_resolve_error(env, rc);
    }
    uint32_t ksz = bpf_map__key_size(m);
    uint32_t vsz = bpf_map__value_size(m);
    uint32_t mtype = (uint32_t)bpf_map__type(m);
    ERL_NIF_TERM out = map_lookup_percpu_fd(env, fd, mtype, ksz, vsz, &key_bin, 1);
    enif_mutex_unlock(res->lock);
    return out;
}

static ERL_NIF_TERM nif_map_update_percpu(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    ObjectRes *res = NULL;
    char map_name[128];
    ErlNifBinary key_bin;
    unsigned long flags = 0;
    if (argc != 5 ||
        !enif_get_resource(env, argv[0], object_res_type, (void **)&res) ||
        !inspect_cstr_binary(env, argv[1], map_name, sizeof(map_name)) ||
        !enif_inspect_binary(env, argv[2], &key_bin) ||
        !enif_get_ulong(env, argv[4], &flags)) {
        return enif_make_badarg(env);
    }

    enif_mutex_lock(res->lock);
    struct bpf_map *m = NULL;
    int fd = -1;
    int rc = resolve_loaded_map(res, map_name, &m, &fd);
    if (rc != 0) {
        enif_mutex_unlock(res->lock);
        return map_resolve_error(env, rc);
    }
    uint32_t ksz = bpf_map__key_size(m);
    uint32_t vsz = bpf_map__value_size(m);
    uint32_t mtype = (uint32_t)bpf_map__type(m);
    ERL_NIF_TERM out = map_update_percpu_fd(env, fd, mtype, ksz, vsz, &key_bin, argv[3], flags);
    enif_mutex_unlock(res->lock);
    return out;
}

static ERL_NIF_TERM nif_map_pin(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    ObjectRes *res = NULL;
    char map_name[128];
    char path[PIN_PATH_MAX];
    if (argc != 3 ||
        !enif_get_resource(env, argv[0], object_res_type, (void **)&res) ||
        !inspect_cstr_binary(env, argv[1], map_name, sizeof(map_name)) ||
        !inspect_cstr_binary(env, argv[2], path, sizeof(path)) ||
        path[0] == '\0') {
        return enif_make_badarg(env);
    }

    enif_mutex_lock(res->lock);
    struct bpf_map *m = NULL;
    int fd = -1;
    int rc = resolve_loaded_map(res, map_name, &m, &fd);
    if (rc != 0) {
        enif_mutex_unlock(res->lock);
        return map_resolve_error(env, rc);
    }
    int err = bpf_map__pin(m, path);
    enif_mutex_unlock(res->lock);

    if (err != 0) {
        return make_errno_error(env, -err);
    }
    return am_ok;
}

static ERL_NIF_TERM nif_map_unpin(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    ObjectRes *res = NULL;
    char map_name[128];
    char path[PIN_PATH_MAX];
    if (argc != 3 ||
        !enif_get_resource(env, argv[0], object_res_type, (void **)&res) ||
        !inspect_cstr_binary(env, argv[1], map_name, sizeof(map_name)) ||
        !inspect_cstr_binary(env, argv[2], path, sizeof(path)) ||
        path[0] == '\0') {
        return enif_make_badarg(env);
    }

    enif_mutex_lock(res->lock);
    struct bpf_map *m = NULL;
    int fd = -1;
    int rc = resolve_loaded_map(res, map_name, &m, &fd);
    if (rc != 0) {
        enif_mutex_unlock(res->lock);
        return map_resolve_error(env, rc);
    }
    int err = bpf_map__unpin(m, path);
    enif_mutex_unlock(res->lock);

    if (err != 0) {
        return make_errno_error(env, -err);
    }
    return am_ok;
}

static ERL_NIF_TERM nif_map_open_pinned(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    char path[PIN_PATH_MAX];
    if (argc != 1 || !inspect_cstr_binary(env, argv[0], path, sizeof(path)) || path[0] == '\0') {
        return enif_make_badarg(env);
    }

    errno = 0;
    int fd = bpf_obj_get(path);
    if (fd < 0) {
        int saved = errno;
        return make_errno_error(env, saved > 0 ? saved : -fd);
    }
    if (!fd_matches_anon_inode(fd, "anon_inode:bpf-map")) {
        close(fd);
        return make_errno_error(env, EINVAL);
    }

    struct bpf_map_info info;
    memset(&info, 0, sizeof(info));
    __u32 info_len = sizeof(info);
    int err = bpf_map_get_info_by_fd(fd, &info, &info_len);
    if (err != 0) {
        close(fd);
        return make_errno_error(env, -err);
    }

    PinnedMapRes *res = (PinnedMapRes *)enif_alloc_resource(pinned_map_res_type, sizeof(PinnedMapRes));
    if (res == NULL) {
        close(fd);
        return make_errno_error(env, ENOMEM);
    }
    res->lock = enif_mutex_create("refract_pinned_map");
    if (res->lock == NULL) {
        close(fd);
        res->fd = -1;
        enif_release_resource(res);
        return make_errno_error(env, ENOMEM);
    }
    res->fd = fd;
    res->map_type = info.type;
    res->key_size = info.key_size;
    res->value_size = info.value_size;
    res->max_entries = info.max_entries;

    ERL_NIF_TERM term = enif_make_resource(env, res);
    enif_release_resource(res);
    return enif_make_tuple2(env, am_ok, term);
}

static ERL_NIF_TERM nif_pinned_map_close(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    PinnedMapRes *res = NULL;
    if (argc != 1 || !enif_get_resource(env, argv[0], pinned_map_res_type, (void **)&res)) {
        return enif_make_badarg(env);
    }
    enif_mutex_lock(res->lock);
    if (res->fd >= 0) {
        close(res->fd);
        res->fd = -1;
    }
    enif_mutex_unlock(res->lock);
    return am_ok;
}

static ERL_NIF_TERM nif_pinned_map_fd(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    PinnedMapRes *res = NULL;
    if (argc != 1 || !enif_get_resource(env, argv[0], pinned_map_res_type, (void **)&res)) {
        return enif_make_badarg(env);
    }
    enif_mutex_lock(res->lock);
    int fd = res->fd;
    enif_mutex_unlock(res->lock);
    if (fd < 0) {
        return make_error(env, am_closed);
    }
    return enif_make_tuple2(env, am_ok, enif_make_int(env, fd));
}

static ERL_NIF_TERM nif_pinned_map_info(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    PinnedMapRes *res = NULL;
    if (argc != 1 || !enif_get_resource(env, argv[0], pinned_map_res_type, (void **)&res)) {
        return enif_make_badarg(env);
    }
    enif_mutex_lock(res->lock);
    if (res->fd < 0) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_closed);
    }
    struct bpf_map_info info;
    memset(&info, 0, sizeof(info));
    __u32 info_len = sizeof(info);
    int err = bpf_map_get_info_by_fd(res->fd, &info, &info_len);
    enif_mutex_unlock(res->lock);
    if (err != 0) {
        return make_errno_error(env, -err);
    }
    return build_map_info_term(env, &info);
}

static ERL_NIF_TERM nif_pinned_map_lookup(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    PinnedMapRes *res = NULL;
    ErlNifBinary key_bin;
    if (argc != 2 ||
        !enif_get_resource(env, argv[0], pinned_map_res_type, (void **)&res) ||
        !enif_inspect_binary(env, argv[1], &key_bin)) {
        return enif_make_badarg(env);
    }
    enif_mutex_lock(res->lock);
    if (res->fd < 0) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_closed);
    }
    if (key_bin.size != res->key_size || res->value_size == 0) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_bad_size);
    }
    size_t eff_vsz = effective_map_value_size(res->map_type, res->value_size);
    ERL_NIF_TERM val_term;
    unsigned char *val_dst = enif_make_new_binary(env, eff_vsz, &val_term);
    memset(val_dst, 0, eff_vsz);
    int err = bpf_map_lookup_elem(res->fd, key_bin.data, val_dst);
    enif_mutex_unlock(res->lock);
    if (err != 0) {
        return make_errno_error(env, -err);
    }
    return enif_make_tuple2(env, am_ok, val_term);
}

static ERL_NIF_TERM nif_pinned_map_update(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    PinnedMapRes *res = NULL;
    ErlNifBinary key_bin;
    ErlNifBinary val_bin;
    unsigned long flags = 0;
    if (argc != 4 ||
        !enif_get_resource(env, argv[0], pinned_map_res_type, (void **)&res) ||
        !enif_inspect_binary(env, argv[1], &key_bin) ||
        !enif_inspect_binary(env, argv[2], &val_bin) ||
        !enif_get_ulong(env, argv[3], &flags)) {
        return enif_make_badarg(env);
    }
    enif_mutex_lock(res->lock);
    if (res->fd < 0) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_closed);
    }
    size_t eff_vsz = effective_map_value_size(res->map_type, res->value_size);
    if (key_bin.size != res->key_size || val_bin.size != eff_vsz) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_bad_size);
    }
    int err = bpf_map_update_elem(res->fd, key_bin.data, val_bin.data, (__u64)flags);
    enif_mutex_unlock(res->lock);
    if (err != 0) {
        return make_errno_error(env, -err);
    }
    return am_ok;
}

static ERL_NIF_TERM nif_pinned_map_delete(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    PinnedMapRes *res = NULL;
    ErlNifBinary key_bin;
    if (argc != 2 ||
        !enif_get_resource(env, argv[0], pinned_map_res_type, (void **)&res) ||
        !enif_inspect_binary(env, argv[1], &key_bin)) {
        return enif_make_badarg(env);
    }
    enif_mutex_lock(res->lock);
    if (res->fd < 0) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_closed);
    }
    if (key_bin.size != res->key_size) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_bad_size);
    }
    int err = bpf_map_delete_elem(res->fd, key_bin.data);
    enif_mutex_unlock(res->lock);
    if (err != 0) {
        return make_errno_error(env, -err);
    }
    return am_ok;
}

static ERL_NIF_TERM nif_pinned_map_lookup_percpu(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    PinnedMapRes *res = NULL;
    ErlNifBinary key_bin;
    if (argc != 2 ||
        !enif_get_resource(env, argv[0], pinned_map_res_type, (void **)&res) ||
        !enif_inspect_binary(env, argv[1], &key_bin)) {
        return enif_make_badarg(env);
    }
    enif_mutex_lock(res->lock);
    if (res->fd < 0) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_closed);
    }
    ERL_NIF_TERM out = map_lookup_percpu_fd(
        env, res->fd, res->map_type, res->key_size, res->value_size, &key_bin, 0);
    enif_mutex_unlock(res->lock);
    return out;
}

static ERL_NIF_TERM nif_pinned_map_lookup_percpu_sum_u64(
    ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    PinnedMapRes *res = NULL;
    ErlNifBinary key_bin;
    if (argc != 2 ||
        !enif_get_resource(env, argv[0], pinned_map_res_type, (void **)&res) ||
        !enif_inspect_binary(env, argv[1], &key_bin)) {
        return enif_make_badarg(env);
    }
    enif_mutex_lock(res->lock);
    if (res->fd < 0) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_closed);
    }
    ERL_NIF_TERM out = map_lookup_percpu_fd(
        env, res->fd, res->map_type, res->key_size, res->value_size, &key_bin, 1);
    enif_mutex_unlock(res->lock);
    return out;
}

static ERL_NIF_TERM nif_pinned_map_update_percpu(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    PinnedMapRes *res = NULL;
    ErlNifBinary key_bin;
    unsigned long flags = 0;
    if (argc != 4 ||
        !enif_get_resource(env, argv[0], pinned_map_res_type, (void **)&res) ||
        !enif_inspect_binary(env, argv[1], &key_bin) ||
        !enif_get_ulong(env, argv[3], &flags)) {
        return enif_make_badarg(env);
    }
    enif_mutex_lock(res->lock);
    if (res->fd < 0) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_closed);
    }
    ERL_NIF_TERM out = map_update_percpu_fd(
        env, res->fd, res->map_type, res->key_size, res->value_size, &key_bin, argv[2], flags);
    enif_mutex_unlock(res->lock);
    return out;
}

static ERL_NIF_TERM nif_map_put_prog(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    ObjectRes *res = NULL;
    char map_name[128];
    unsigned int slot = 0;
    if (argc != 4 ||
        !enif_get_resource(env, argv[0], object_res_type, (void **)&res) ||
        !inspect_cstr_binary(env, argv[1], map_name, sizeof(map_name)) ||
        !enif_get_uint(env, argv[2], &slot)) {
        return enif_make_badarg(env);
    }

    int raw_prog_fd = -1;
    ObjectRes *target_obj = NULL;
    char target_prog_name[128] = {0};
    const ERL_NIF_TERM *tup = NULL;
    int arity = 0;

    if (enif_get_int(env, argv[3], &raw_prog_fd)) {
        if (raw_prog_fd < 0) {
            return make_errno_error(env, EBADF);
        }
    } else if (enif_get_tuple(env, argv[3], &arity, &tup) && arity == 2 &&
               enif_get_resource(env, tup[0], object_res_type, (void **)&target_obj) &&
               inspect_cstr_binary(env, tup[1], target_prog_name, sizeof(target_prog_name))) {
        /* Lock target_obj safely with res below */
    } else {
        return enif_make_badarg(env);
    }

    if (target_obj == NULL || target_obj == res) {
        enif_mutex_lock(res->lock);
    } else if ((uintptr_t)res < (uintptr_t)target_obj) {
        enif_mutex_lock(res->lock);
        enif_mutex_lock(target_obj->lock);
    } else {
        enif_mutex_lock(target_obj->lock);
        enif_mutex_lock(res->lock);
    }

    ERL_NIF_TERM reply = am_ok;
    struct bpf_map *m = NULL;
    int map_fd = -1;
    int rc = resolve_loaded_map(res, map_name, &m, &map_fd);
    if (rc != 0) {
        reply = map_resolve_error(env, rc);
    } else if (bpf_map__type(m) != BPF_MAP_TYPE_PROG_ARRAY ||
               bpf_map__key_size(m) != sizeof(uint32_t) ||
               bpf_map__value_size(m) != sizeof(uint32_t)) {
        reply = make_errno_error(env, EINVAL);
    } else {
        int prog_fd = raw_prog_fd;
        if (target_obj != NULL) {
            if (target_obj->closed || target_obj->obj == NULL) {
                reply = make_error(env, am_closed);
            } else if (!target_obj->loaded) {
                reply = make_error(env, am_not_loaded);
            } else {
                struct bpf_program *tp =
                    bpf_object__find_program_by_name(target_obj->obj, target_prog_name);
                if (tp == NULL) {
                    reply = make_error(env, am_not_found);
                } else {
                    prog_fd = bpf_program__fd(tp);
                    if (prog_fd < 0) {
                        reply = make_errno_error(env, EBADF);
                    }
                }
            }
        }
        if (enif_is_identical(reply, am_ok)) {
            uint32_t key_u32 = (uint32_t)slot;
            uint32_t val_u32 = (uint32_t)prog_fd;
            int err = bpf_map_update_elem(map_fd, &key_u32, &val_u32, BPF_ANY);
            if (err != 0) {
                reply = make_errno_error(env, -err);
            }
        }
    }

    if (target_obj == NULL || target_obj == res) {
        enif_mutex_unlock(res->lock);
    } else {
        enif_mutex_unlock(res->lock);
        enif_mutex_unlock(target_obj->lock);
    }

    return reply;
}

static ERL_NIF_TERM nif_pinned_map_put_prog(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    PinnedMapRes *pmap = NULL;
    unsigned int slot = 0;
    if (argc != 3 ||
        !enif_get_resource(env, argv[0], pinned_map_res_type, (void **)&pmap) ||
        !enif_get_uint(env, argv[1], &slot)) {
        return enif_make_badarg(env);
    }

    int raw_prog_fd = -1;
    ObjectRes *target_obj = NULL;
    char target_prog_name[128] = {0};
    const ERL_NIF_TERM *tup = NULL;
    int arity = 0;

    if (enif_get_int(env, argv[2], &raw_prog_fd)) {
        if (raw_prog_fd < 0) {
            return make_errno_error(env, EBADF);
        }
    } else if (enif_get_tuple(env, argv[2], &arity, &tup) && arity == 2 &&
               enif_get_resource(env, tup[0], object_res_type, (void **)&target_obj) &&
               inspect_cstr_binary(env, tup[1], target_prog_name, sizeof(target_prog_name))) {
        /* Lock pmap then target_obj below */
    } else {
        return enif_make_badarg(env);
    }

    enif_mutex_lock(pmap->lock);
    if (target_obj != NULL) {
        enif_mutex_lock(target_obj->lock);
    }

    ERL_NIF_TERM reply = am_ok;
    if (pmap->fd < 0) {
        reply = make_error(env, am_closed);
    } else if (pmap->map_type != BPF_MAP_TYPE_PROG_ARRAY ||
               pmap->key_size != sizeof(uint32_t) ||
               pmap->value_size != sizeof(uint32_t)) {
        reply = make_errno_error(env, EINVAL);
    } else {
        int prog_fd = raw_prog_fd;
        if (target_obj != NULL) {
            if (target_obj->closed || target_obj->obj == NULL) {
                reply = make_error(env, am_closed);
            } else if (!target_obj->loaded) {
                reply = make_error(env, am_not_loaded);
            } else {
                struct bpf_program *tp =
                    bpf_object__find_program_by_name(target_obj->obj, target_prog_name);
                if (tp == NULL) {
                    reply = make_error(env, am_not_found);
                } else {
                    prog_fd = bpf_program__fd(tp);
                    if (prog_fd < 0) {
                        reply = make_errno_error(env, EBADF);
                    }
                }
            }
        }
        if (enif_is_identical(reply, am_ok)) {
            uint32_t key_u32 = (uint32_t)slot;
            uint32_t val_u32 = (uint32_t)prog_fd;
            int err = bpf_map_update_elem(pmap->fd, &key_u32, &val_u32, BPF_ANY);
            if (err != 0) {
                reply = make_errno_error(env, -err);
            }
        }
    }

    if (target_obj != NULL) {
        enif_mutex_unlock(target_obj->lock);
    }
    enif_mutex_unlock(pmap->lock);
    return reply;
}

static ERL_NIF_TERM map_lookup_batch_dup_fd(
    ErlNifEnv *env,
    int dup_fd,
    uint32_t ksz,
    size_t eff_vsz,
    unsigned int batch_size,
    unsigned int max_entries
) {
    size_t tok_sz = (ksz < 8u) ? 8u : (size_t)ksz;
    unsigned char *tok_a = (unsigned char *)calloc(1, tok_sz);
    unsigned char *tok_b = (unsigned char *)calloc(1, tok_sz);
    unsigned char *keys = (unsigned char *)calloc(batch_size, ksz);
    unsigned char *vals = (unsigned char *)calloc(batch_size, eff_vsz);
    if (!tok_a || !tok_b || !keys || !vals) {
        free(tok_a);
        free(tok_b);
        free(keys);
        free(vals);
        close(dup_fd);
        return make_errno_error(env, ENOMEM);
    }

    void *in_batch = NULL;
    void *out_batch = tok_a;
    unsigned int collected = 0;
    ERL_NIF_TERM acc = enif_make_list(env, 0);
    int final_err = 0;

    while (collected < max_entries) {
        unsigned int remain = max_entries - collected;
        __u32 count = batch_size;
        int err = bpf_map_lookup_batch(dup_fd, in_batch, out_batch, keys, vals, &count, NULL);
        if (err == 0 || err == -ENOENT) {
            __u32 take = (count < remain) ? count : remain;
            for (__u32 i = 0; i < take; i++) {
                ERL_NIF_TERM kterm = make_binary_from_bytes(env, keys + (size_t)i * ksz, ksz);
                ERL_NIF_TERM vterm = make_binary_from_bytes(env, vals + (size_t)i * eff_vsz, eff_vsz);
                acc = enif_make_list_cell(env, enif_make_tuple2(env, kterm, vterm), acc);
            }
            collected += take;
            if (err == -ENOENT || count == 0 || collected >= max_entries) {
                break;
            }
            in_batch = out_batch;
            out_batch = (out_batch == tok_a) ? tok_b : tok_a;
        } else {
            final_err = -err;
            break;
        }
    }

    free(tok_a);
    free(tok_b);
    free(keys);
    free(vals);
    close(dup_fd);

    if (final_err != 0) {
        return make_errno_error(env, final_err);
    }
    ERL_NIF_TERM ordered;
    enif_make_reverse_list(env, acc, &ordered);
    return enif_make_tuple2(env, am_ok, ordered);
}

static ERL_NIF_TERM nif_map_lookup_batch(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    ObjectRes *res = NULL;
    char map_name[128];
    unsigned int batch_size = 0;
    unsigned int max_entries = 0;
    if (argc != 4 ||
        !enif_get_resource(env, argv[0], object_res_type, (void **)&res) ||
        !inspect_cstr_binary(env, argv[1], map_name, sizeof(map_name)) ||
        !enif_get_uint(env, argv[2], &batch_size) ||
        !enif_get_uint(env, argv[3], &max_entries) ||
        batch_size == 0 || batch_size > MAX_BATCH_SIZE || max_entries == 0) {
        return enif_make_badarg(env);
    }

    enif_mutex_lock(res->lock);
    struct bpf_map *m = NULL;
    int fd = -1;
    int rc = resolve_loaded_map(res, map_name, &m, &fd);
    if (rc != 0) {
        enif_mutex_unlock(res->lock);
        return map_resolve_error(env, rc);
    }
    uint32_t ksz = bpf_map__key_size(m);
    uint32_t vsz = bpf_map__value_size(m);
    uint32_t mtype = (uint32_t)bpf_map__type(m);
    if (ksz == 0 || vsz == 0) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_bad_size);
    }
    size_t eff_vsz = effective_map_value_size(mtype, vsz);

    /* Duplicate FD briefly so we do not hold the object mutex during batch syscall */
    int dup_fd = fcntl(fd, F_DUPFD_CLOEXEC, 0);
    int dup_err = errno;
    enif_mutex_unlock(res->lock);
    if (dup_fd < 0) {
        return make_errno_error(env, dup_err);
    }

    return map_lookup_batch_dup_fd(env, dup_fd, ksz, eff_vsz, batch_size, max_entries);
}

static ERL_NIF_TERM nif_pinned_map_lookup_batch(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    PinnedMapRes *res = NULL;
    unsigned int batch_size = 0;
    unsigned int max_entries = 0;
    if (argc != 3 ||
        !enif_get_resource(env, argv[0], pinned_map_res_type, (void **)&res) ||
        !enif_get_uint(env, argv[1], &batch_size) ||
        !enif_get_uint(env, argv[2], &max_entries) ||
        batch_size == 0 || batch_size > MAX_BATCH_SIZE || max_entries == 0) {
        return enif_make_badarg(env);
    }

    enif_mutex_lock(res->lock);
    if (res->fd < 0) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_closed);
    }
    uint32_t ksz = res->key_size;
    uint32_t vsz = res->value_size;
    uint32_t mtype = res->map_type;
    if (ksz == 0 || vsz == 0) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_bad_size);
    }
    size_t eff_vsz = effective_map_value_size(mtype, vsz);
    int dup_fd = fcntl(res->fd, F_DUPFD_CLOEXEC, 0);
    int dup_err = errno;
    enif_mutex_unlock(res->lock);
    if (dup_fd < 0) {
        return make_errno_error(env, dup_err);
    }

    return map_lookup_batch_dup_fd(env, dup_fd, ksz, eff_vsz, batch_size, max_entries);
}

/* ==================== Zero-Polling RingBuf via enif_select ==================== */

static int ringbuf_sample_cb(void *ctx, void *data, size_t size) {
    RingBufRes *res = (RingBufRes *)ctx;
    /*
     * libbpf advances consumer_pos for the current sample even when sample_cb
     * returns a negative error code. Always retain the current sample before
     * returning -EAGAIN so bounded draining never drops or duplicates events.
     */
    if (res->consume_mode == RB_CONSUME_LIST) {
        if (res->consume_env == NULL) {
            return 0;
        }
        ERL_NIF_TERM sample = make_binary_from_bytes(res->consume_env, data, size);
        res->consume_list = enif_make_list_cell(res->consume_env, sample, res->consume_list);
        res->consume_count++;
        if (res->consume_max_events > 0 && res->consume_count >= res->consume_max_events) {
            res->consume_hit_limit = 1;
            return -EAGAIN;
        }
        return 0;
    }

    if (res->consume_mode == RB_CONSUME_PACKED) {
        if (size > UINT32_MAX || size > SIZE_MAX - 4u || res->pack_len > SIZE_MAX - 4u - size) {
            res->consume_oom = 1;
            return -ENOMEM;
        }
        size_t needed = res->pack_len + 4u + size;
        if (needed > res->pack_cap) {
            size_t new_cap = res->pack_cap ? res->pack_cap : 4096u;
            while (new_cap < needed) {
                if (new_cap > SIZE_MAX / 2u) {
                    new_cap = needed;
                    break;
                }
                new_cap *= 2u;
            }
            size_t soft_cap = (res->pack_max_bytes <= SIZE_MAX - 4096u)
                                  ? (res->pack_max_bytes + 4096u)
                                  : SIZE_MAX;
            if (new_cap > soft_cap && soft_cap >= needed) {
                new_cap = soft_cap;
            }
            unsigned char *nb = (unsigned char *)realloc(res->pack_buf, new_cap);
            if (nb == NULL) {
                res->consume_oom = 1;
                return -ENOMEM;
            }
            res->pack_buf = nb;
            res->pack_cap = new_cap;
        }
        uint32_t len32 = (uint32_t)size;
        unsigned char *p = res->pack_buf + res->pack_len;
        p[0] = (unsigned char)(len32 & 0xFFu);
        p[1] = (unsigned char)((len32 >> 8) & 0xFFu);
        p[2] = (unsigned char)((len32 >> 16) & 0xFFu);
        p[3] = (unsigned char)((len32 >> 24) & 0xFFu);
        if (size > 0) {
            memcpy(p + 4, data, size);
        }
        res->pack_len = needed;
        res->consume_count++;
        if ((res->consume_max_events > 0 && res->consume_count >= res->consume_max_events) ||
            (res->pack_max_bytes > 0 && res->pack_len >= res->pack_max_bytes)) {
            res->consume_hit_limit = 1;
            return -EAGAIN;
        }
        return 0;
    }

    return 0;
}

static ERL_NIF_TERM ringbuf_open_from_dup_fd(ErlNifEnv *env, int dup_fd) {
    RingBufRes *res = (RingBufRes *)enif_alloc_resource(ringbuf_res_type, sizeof(RingBufRes));
    if (res == NULL) {
        close(dup_fd);
        return make_errno_error(env, ENOMEM);
    }
    memset(res, 0, sizeof(*res));
    res->epoll_fd = -1;
    res->map_fd = dup_fd;
    res->lock = enif_mutex_create("refract_ringbuf");
    if (res->lock == NULL) {
        close(dup_fd);
        res->map_fd = -1;
        res->closed = 1;
        enif_release_resource(res);
        return make_errno_error(env, ENOMEM);
    }

    errno = 0;
    struct ring_buffer *rb = ring_buffer__new(dup_fd, ringbuf_sample_cb, res, NULL);
    int rb_err = errno;
    if (rb == NULL) {
        if (rb_err == 0) {
            rb_err = EINVAL;
        }
        enif_release_resource(res);
        return make_errno_error(env, rb_err);
    }

    int epfd = ring_buffer__epoll_fd(rb);
    if (epfd < 0) {
        ring_buffer__free(rb);
        enif_release_resource(res);
        return make_errno_error(env, EBADF);
    }
    res->rb = rb;
    res->epoll_fd = epfd;

    ErlNifPid self_pid;
    if (enif_self(env, &self_pid) != NULL) {
        if (enif_monitor_process(env, res, &self_pid, &res->mon) == 0) {
            res->has_mon = 1;
        }
    }

    ERL_NIF_TERM rb_term = enif_make_resource(env, res);
    enif_release_resource(res);
    return enif_make_tuple2(env, am_ok, rb_term);
}

static ERL_NIF_TERM nif_ringbuf_open(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    ObjectRes *ores = NULL;
    char map_name[128];
    if (argc != 2 ||
        !enif_get_resource(env, argv[0], object_res_type, (void **)&ores) ||
        !inspect_cstr_binary(env, argv[1], map_name, sizeof(map_name))) {
        return enif_make_badarg(env);
    }

    enif_mutex_lock(ores->lock);
    struct bpf_map *m = NULL;
    int orig_fd = -1;
    int rc = resolve_loaded_map(ores, map_name, &m, &orig_fd);
    if (rc != 0) {
        enif_mutex_unlock(ores->lock);
        return map_resolve_error(env, rc);
    }
    int dup_fd = fcntl(orig_fd, F_DUPFD_CLOEXEC, 0);
    int dup_err = errno;
    enif_mutex_unlock(ores->lock);
    if (dup_fd < 0) {
        return make_errno_error(env, dup_err);
    }

    return ringbuf_open_from_dup_fd(env, dup_fd);
}

static ERL_NIF_TERM nif_ringbuf_open_pinned(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    PinnedMapRes *pmap = NULL;
    if (argc != 1 || !enif_get_resource(env, argv[0], pinned_map_res_type, (void **)&pmap)) {
        return enif_make_badarg(env);
    }

    enif_mutex_lock(pmap->lock);
    if (pmap->fd < 0) {
        enif_mutex_unlock(pmap->lock);
        return make_error(env, am_closed);
    }
    int dup_fd = fcntl(pmap->fd, F_DUPFD_CLOEXEC, 0);
    int dup_err = errno;
    enif_mutex_unlock(pmap->lock);
    if (dup_fd < 0) {
        return make_errno_error(env, dup_err);
    }

    return ringbuf_open_from_dup_fd(env, dup_fd);
}

static ERL_NIF_TERM nif_ringbuf_map_fd(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    RingBufRes *res = NULL;
    if (argc != 1 || !enif_get_resource(env, argv[0], ringbuf_res_type, (void **)&res)) {
        return enif_make_badarg(env);
    }
    enif_mutex_lock(res->lock);
    int fd = res->closed ? -1 : res->map_fd;
    enif_mutex_unlock(res->lock);
    if (fd < 0) {
        return make_error(env, am_closed);
    }
    return enif_make_tuple2(env, am_ok, enif_make_int(env, fd));
}

static ERL_NIF_TERM nif_ringbuf_select(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    RingBufRes *res = NULL;
    if (argc != 2 || !enif_get_resource(env, argv[0], ringbuf_res_type, (void **)&res)) {
        return enif_make_badarg(env);
    }

    enif_mutex_lock(res->lock);
    if (res->closed || res->closing || res->epoll_fd < 0) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_closed);
    }
    /* Ensure the selecting process is monitored for automatic ERL_NIF_SELECT_STOP on crash */
    ErlNifPid caller_pid;
    if (enif_self(env, &caller_pid) != NULL) {
        if (res->has_mon) {
            enif_demonitor_process(env, res, &res->mon);
            res->has_mon = 0;
        }
        if (enif_monitor_process(env, res, &caller_pid, &res->mon) == 0) {
            res->has_mon = 1;
        }
    }
    int ret = enif_select(env, (ErlNifEvent)res->epoll_fd, ERL_NIF_SELECT_READ, res, NULL, argv[1]);
    if (ret >= 0) {
        res->selected = 1;
        if (!res->kept_for_select) {
            enif_keep_resource(res);
            res->kept_for_select = 1;
        }
    }
    enif_mutex_unlock(res->lock);

    if (ret < 0) {
        return make_errno_error(env, EINVAL);
    }
    return am_ok;
}

static ERL_NIF_TERM nif_ringbuf_consume(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    RingBufRes *res = NULL;
    unsigned int max_events = 0;
    if (argc != 2 ||
        !enif_get_resource(env, argv[0], ringbuf_res_type, (void **)&res) ||
        !enif_get_uint(env, argv[1], &max_events) ||
        max_events == 0 || max_events > MAX_RINGBUF_MAX_EVENTS) {
        return enif_make_badarg(env);
    }

    enif_mutex_lock(res->lock);
    if (res->closed || res->closing || res->rb == NULL) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_closed);
    }
    res->consume_mode = RB_CONSUME_LIST;
    res->consume_env = env;
    res->consume_list = enif_make_list(env, 0);
    res->consume_count = 0;
    res->consume_max_events = (size_t)max_events;
    res->consume_hit_limit = 0;
    res->consume_oom = 0;

    int n = ring_buffer__consume(res->rb);

    ERL_NIF_TERM raw_list = res->consume_list;
    int hit_limit = res->consume_hit_limit;
    res->consume_mode = RB_CONSUME_NONE;
    res->consume_env = NULL;
    res->consume_list = 0;
    res->consume_count = 0;
    res->consume_max_events = 0;
    res->consume_hit_limit = 0;
    enif_mutex_unlock(res->lock);

    if (n < 0 && !(n == -EAGAIN && hit_limit)) {
        return make_errno_error(env, -n);
    }
    ERL_NIF_TERM ordered;
    enif_make_reverse_list(env, raw_list, &ordered);
    return enif_make_tuple3(env, am_ok, ordered, hit_limit ? am_true : am_false);
}

static ERL_NIF_TERM nif_ringbuf_consume_packed(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    RingBufRes *res = NULL;
    unsigned int max_events = 0;
    unsigned long max_bytes = 0;
    if (argc != 3 ||
        !enif_get_resource(env, argv[0], ringbuf_res_type, (void **)&res) ||
        !enif_get_uint(env, argv[1], &max_events) ||
        !enif_get_ulong(env, argv[2], &max_bytes) ||
        max_events == 0 || max_events > MAX_RINGBUF_MAX_EVENTS ||
        max_bytes == 0 || max_bytes > MAX_RINGBUF_PACKED_BYTES) {
        return enif_make_badarg(env);
    }

    enif_mutex_lock(res->lock);
    if (res->closed || res->closing || res->rb == NULL) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_closed);
    }
    res->consume_mode = RB_CONSUME_PACKED;
    res->consume_env = env;
    res->consume_count = 0;
    res->consume_max_events = (size_t)max_events;
    res->pack_len = 0;
    res->pack_max_bytes = (size_t)max_bytes;
    res->consume_hit_limit = 0;
    res->consume_oom = 0;

    int n = ring_buffer__consume(res->rb);

    size_t count = res->consume_count;
    size_t pack_len = res->pack_len;
    int hit_limit = res->consume_hit_limit;
    int oom = res->consume_oom;

    ERL_NIF_TERM packed_term = 0;
    if (!oom && (n >= 0 || (n == -EAGAIN && hit_limit))) {
        unsigned char *dst = enif_make_new_binary(env, pack_len, &packed_term);
        if (pack_len > 0 && res->pack_buf != NULL) {
            memcpy(dst, res->pack_buf, pack_len);
        }
    }

    if (res->pack_cap > RINGBUF_PACK_RETAIN_CAP &&
        res->pack_cap > (size_t)max_bytes * 2u) {
        free(res->pack_buf);
        res->pack_buf = NULL;
        res->pack_cap = 0;
    }

    res->consume_mode = RB_CONSUME_NONE;
    res->consume_env = NULL;
    res->consume_count = 0;
    res->consume_max_events = 0;
    res->pack_len = 0;
    res->pack_max_bytes = 0;
    res->consume_hit_limit = 0;
    res->consume_oom = 0;
    enif_mutex_unlock(res->lock);

    if (oom) {
        return make_errno_error(env, ENOMEM);
    }
    if (n < 0 && !(n == -EAGAIN && hit_limit)) {
        return make_errno_error(env, -n);
    }
    return enif_make_tuple4(
        env,
        am_ok,
        enif_make_uint64(env, (uint64_t)count),
        packed_term,
        hit_limit ? am_true : am_false
    );
}

static ERL_NIF_TERM nif_ringbuf_close(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    RingBufRes *res = NULL;
    if (argc != 1 || !enif_get_resource(env, argv[0], ringbuf_res_type, (void **)&res)) {
        return enif_make_badarg(env);
    }
    ringbuf_initiate_stop(env, res);
    return am_ok;
}

/* ==================== Runtime Stats & Live Introspection ==================== */

static ERL_NIF_TERM nif_enable_runtime_stats(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argv;
    if (argc != 0) {
        return enif_make_badarg(env);
    }
    errno = 0;
    int fd = bpf_enable_stats(BPF_STATS_RUN_TIME);
    if (fd < 0) {
        int saved = errno;
        return make_errno_error(env, saved > 0 ? saved : -fd);
    }
    StatsGuardRes *res = (StatsGuardRes *)enif_alloc_resource(stats_res_type, sizeof(StatsGuardRes));
    if (res == NULL) {
        close(fd);
        return make_errno_error(env, ENOMEM);
    }
    res->lock = enif_mutex_create("refract_stats");
    if (res->lock == NULL) {
        close(fd);
        res->fd = -1;
        enif_release_resource(res);
        return make_errno_error(env, ENOMEM);
    }
    res->fd = fd;
    ERL_NIF_TERM term = enif_make_resource(env, res);
    enif_release_resource(res);
    return enif_make_tuple2(env, am_ok, term);
}

static ERL_NIF_TERM nif_disable_runtime_stats(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    StatsGuardRes *res = NULL;
    if (argc != 1 || !enif_get_resource(env, argv[0], stats_res_type, (void **)&res)) {
        return enif_make_badarg(env);
    }
    enif_mutex_lock(res->lock);
    if (res->fd >= 0) {
        close(res->fd);
        res->fd = -1;
    }
    enif_mutex_unlock(res->lock);
    return am_ok;
}

static ERL_NIF_TERM query_prog_info_fd(ErlNifEnv *env, int prog_fd) {
    struct bpf_prog_info info;
    memset(&info, 0, sizeof(info));
    __u32 info_len = sizeof(info);

    int err = bpf_prog_get_info_by_fd(prog_fd, &info, &info_len);
    if (err != 0) {
        return make_errno_error(env, -err);
    }

    uint32_t *map_ids = NULL;
    uint32_t nr_maps = info.nr_map_ids;
    if (nr_maps > MAX_MAP_IDS_QUERY) {
        nr_maps = MAX_MAP_IDS_QUERY;
    }
    if (nr_maps > 0) {
        map_ids = (uint32_t *)calloc(nr_maps, sizeof(uint32_t));
        if (map_ids == NULL) {
            return make_errno_error(env, ENOMEM);
        }
        memset(&info, 0, sizeof(info));
        info.nr_map_ids = nr_maps;
        info.map_ids = (uintptr_t)map_ids;
        info_len = sizeof(info);
        err = bpf_prog_get_info_by_fd(prog_fd, &info, &info_len);
        if (err != 0) {
            free(map_ids);
            return make_errno_error(env, -err);
        }
        if (info.nr_map_ids < nr_maps) {
            nr_maps = info.nr_map_ids;
        }
    }

    char tag_hex[BPF_TAG_SIZE * 2 + 1];
    static const char hex_digits[] = "0123456789abcdef";
    for (size_t i = 0; i < BPF_TAG_SIZE; i++) {
        tag_hex[i * 2] = hex_digits[(info.tag[i] >> 4) & 0xF];
        tag_hex[i * 2 + 1] = hex_digits[info.tag[i] & 0xF];
    }
    tag_hex[BPF_TAG_SIZE * 2] = '\0';

    ERL_NIF_TERM map_ids_list = enif_make_list(env, 0);
    for (uint32_t i = nr_maps; i > 0; i--) {
        map_ids_list = enif_make_list_cell(env, enif_make_uint(env, map_ids[i - 1]), map_ids_list);
    }
    free(map_ids);

    ERL_NIF_TERM out = enif_make_new_map(env);
    enif_make_map_put(env, out, am_id, enif_make_uint(env, info.id), &out);
    enif_make_map_put(env, out, am_tag, make_binary_from_bytes(env, tag_hex, BPF_TAG_SIZE * 2), &out);
    enif_make_map_put(env, out, am_name, make_binary_from_cstr(env, info.name), &out);
    enif_make_map_put(env, out, am_type, prog_type_to_atom(env, info.type), &out);
    enif_make_map_put(env, out, am_type_id, enif_make_uint(env, info.type), &out);
    enif_make_map_put(env, out, am_run_cnt, enif_make_uint64(env, info.run_cnt), &out);
    enif_make_map_put(env, out, am_run_time_ns, enif_make_uint64(env, info.run_time_ns), &out);
    enif_make_map_put(env, out, am_recursion_misses, enif_make_uint64(env, info.recursion_misses), &out);
    enif_make_map_put(env, out, am_verified_insns, enif_make_uint(env, info.verified_insns), &out);
    enif_make_map_put(env, out, am_xlated_prog_len, enif_make_uint(env, info.xlated_prog_len), &out);
    enif_make_map_put(env, out, am_jited_prog_len, enif_make_uint(env, info.jited_prog_len), &out);
    enif_make_map_put(env, out, am_btf_id, enif_make_uint(env, info.btf_id), &out);
    enif_make_map_put(env, out, am_gpl_compatible, info.gpl_compatible ? am_true : am_false, &out);
    enif_make_map_put(env, out, am_load_time_ns, enif_make_uint64(env, info.load_time), &out);
    enif_make_map_put(env, out, am_created_by_uid, enif_make_uint(env, info.created_by_uid), &out);
    enif_make_map_put(env, out, am_map_ids, map_ids_list, &out);

    return enif_make_tuple2(env, am_ok, out);
}

static ERL_NIF_TERM nif_prog_info(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    ObjectRes *res = NULL;
    char prog_name[128];
    if (argc != 2 ||
        !enif_get_resource(env, argv[0], object_res_type, (void **)&res) ||
        !inspect_cstr_binary(env, argv[1], prog_name, sizeof(prog_name))) {
        return enif_make_badarg(env);
    }

    enif_mutex_lock(res->lock);
    if (res->closed || res->obj == NULL) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_closed);
    }
    if (!res->loaded) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_not_loaded);
    }
    struct bpf_program *prog = bpf_object__find_program_by_name(res->obj, prog_name);
    if (prog == NULL) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_not_found);
    }
    int fd = bpf_program__fd(prog);
    if (fd < 0) {
        enif_mutex_unlock(res->lock);
        return make_errno_error(env, EBADF);
    }
    ERL_NIF_TERM out = query_prog_info_fd(env, fd);
    enif_mutex_unlock(res->lock);
    return out;
}

static ERL_NIF_TERM nif_prog_info_by_id(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    unsigned int id = 0;
    if (argc != 1 || !enif_get_uint(env, argv[0], &id)) {
        return enif_make_badarg(env);
    }
    int fd = bpf_prog_get_fd_by_id(id);
    if (fd < 0) {
        return make_errno_error(env, -fd);
    }
    ERL_NIF_TERM out = query_prog_info_fd(env, fd);
    close(fd);
    return out;
}

static ERL_NIF_TERM query_link_info_fd(ErlNifEnv *env, int link_fd) {
    struct bpf_link_info info;
    memset(&info, 0, sizeof(info));
    __u32 info_len = sizeof(info);
    int err = bpf_link_get_info_by_fd(link_fd, &info, &info_len);
    if (err != 0) {
        return make_errno_error(env, -err);
    }
    ERL_NIF_TERM out = enif_make_new_map(env);
    enif_make_map_put(env, out, am_id, enif_make_uint(env, info.id), &out);
    enif_make_map_put(env, out, am_type, link_type_to_atom(env, info.type), &out);
    enif_make_map_put(env, out, am_type_id, enif_make_uint(env, info.type), &out);
    enif_make_map_put(env, out, am_prog_id, enif_make_uint(env, info.prog_id), &out);
    return enif_make_tuple2(env, am_ok, out);
}

static ERL_NIF_TERM query_prog_dump_fd(ErlNifEnv *env, int prog_fd) {
    struct bpf_prog_info info;
    memset(&info, 0, sizeof(info));
    __u32 info_len = sizeof(info);

    int err = bpf_prog_get_info_by_fd(prog_fd, &info, &info_len);
    if (err != 0) {
        return make_errno_error(env, -err);
    }

    uint32_t xlated_len = info.xlated_prog_len;
    uint32_t jited_len = info.jited_prog_len;
    if (xlated_len > MAX_PROG_DUMP_BYTES || jited_len > MAX_PROG_DUMP_BYTES) {
        return make_errno_error(env, E2BIG);
    }

    unsigned char *xlated_buf = NULL;
    unsigned char *jited_buf = NULL;
    uint32_t actual_xlated = 0;
    uint32_t actual_jited = 0;

    if (xlated_len > 0) {
        xlated_buf = (unsigned char *)calloc(1, xlated_len);
        if (xlated_buf == NULL) {
            return make_errno_error(env, ENOMEM);
        }
    }
    if (jited_len > 0) {
        jited_buf = (unsigned char *)calloc(1, jited_len);
        if (jited_buf == NULL) {
            free(xlated_buf);
            return make_errno_error(env, ENOMEM);
        }
    }

    if (xlated_len > 0 || jited_len > 0) {
        memset(&info, 0, sizeof(info));
        if (xlated_buf != NULL) {
            info.xlated_prog_len = xlated_len;
            info.xlated_prog_insns = (uintptr_t)xlated_buf;
        }
        if (jited_buf != NULL) {
            info.jited_prog_len = jited_len;
            info.jited_prog_insns = (uintptr_t)jited_buf;
        }
        info_len = sizeof(info);
        err = bpf_prog_get_info_by_fd(prog_fd, &info, &info_len);
        if (err != 0) {
            free(xlated_buf);
            free(jited_buf);
            return make_errno_error(env, -err);
        }
        actual_xlated = (info.xlated_prog_len < xlated_len) ? info.xlated_prog_len : xlated_len;
        actual_jited = (info.jited_prog_len < jited_len) ? info.jited_prog_len : jited_len;
    }

    ERL_NIF_TERM xlated_term = make_binary_from_bytes(env, xlated_buf, actual_xlated);
    ERL_NIF_TERM jited_term = make_binary_from_bytes(env, jited_buf, actual_jited);
    free(xlated_buf);
    free(jited_buf);

    ERL_NIF_TERM out = enif_make_new_map(env);
    enif_make_map_put(env, out, am_xlated, xlated_term, &out);
    enif_make_map_put(env, out, am_jited, jited_term, &out);
    return enif_make_tuple2(env, am_ok, out);
}

static ERL_NIF_TERM nif_prog_dump(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    ObjectRes *res = NULL;
    char prog_name[128];
    if (argc != 2 ||
        !enif_get_resource(env, argv[0], object_res_type, (void **)&res) ||
        !inspect_cstr_binary(env, argv[1], prog_name, sizeof(prog_name))) {
        return enif_make_badarg(env);
    }

    enif_mutex_lock(res->lock);
    if (res->closed || res->obj == NULL) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_closed);
    }
    if (!res->loaded) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_not_loaded);
    }
    struct bpf_program *prog = bpf_object__find_program_by_name(res->obj, prog_name);
    if (prog == NULL) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_not_found);
    }
    int fd = bpf_program__fd(prog);
    if (fd < 0) {
        enif_mutex_unlock(res->lock);
        return make_errno_error(env, EBADF);
    }
    int dup_fd = fcntl(fd, F_DUPFD_CLOEXEC, 0);
    int dup_err = errno;
    enif_mutex_unlock(res->lock);
    if (dup_fd < 0) {
        return make_errno_error(env, dup_err);
    }

    ERL_NIF_TERM out = query_prog_dump_fd(env, dup_fd);
    close(dup_fd);
    return out;
}

static ERL_NIF_TERM nif_prog_dump_by_id(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    unsigned int id = 0;
    if (argc != 1 || !enif_get_uint(env, argv[0], &id)) {
        return enif_make_badarg(env);
    }
    int fd = bpf_prog_get_fd_by_id(id);
    if (fd < 0) {
        return make_errno_error(env, -fd);
    }
    ERL_NIF_TERM out = query_prog_dump_fd(env, fd);
    close(fd);
    return out;
}

static ERL_NIF_TERM nif_prog_test_run(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    ObjectRes *res = NULL;
    char prog_name[128];
    ErlNifBinary data_in;
    if (argc != 4 ||
        !enif_get_resource(env, argv[0], object_res_type, (void **)&res) ||
        !inspect_cstr_binary(env, argv[1], prog_name, sizeof(prog_name)) ||
        !enif_inspect_binary(env, argv[2], &data_in) ||
        !enif_is_map(env, argv[3])) {
        return enif_make_badarg(env);
    }

    if (data_in.size > MAX_TEST_RUN_DATA_SIZE) {
        return make_error(env, am_bad_size);
    }

    unsigned int repeat = 1;
    size_t req_out_sz = 0;
    bool has_cpu = false;
    unsigned int cpu_id = 0;

    ERL_NIF_TERM val;
    if (enif_get_map_value(env, argv[3], am_repeat, &val)) {
        if (!enif_get_uint(env, val, &repeat) || repeat == 0 || repeat > (unsigned int)INT_MAX) {
            return enif_make_badarg(env);
        }
    }
    if (enif_get_map_value(env, argv[3], am_data_out_size, &val)) {
        unsigned long sz = 0;
        if (!enif_get_ulong(env, val, &sz)) {
            return enif_make_badarg(env);
        }
        req_out_sz = (sz > MAX_TEST_RUN_DATA_SIZE) ? MAX_TEST_RUN_DATA_SIZE : (size_t)sz;
    }
    if (enif_get_map_value(env, argv[3], am_cpu, &val)) {
        if (!enif_is_identical(val, am_nil)) {
            if (!enif_get_uint(env, val, &cpu_id)) {
                return enif_make_badarg(env);
            }
            has_cpu = true;
        }
    }

    size_t min_out = data_in.size + TEST_RUN_OUT_HEADROOM;
    size_t out_sz = (req_out_sz > min_out) ? req_out_sz : min_out;
    if (out_sz > MAX_TEST_RUN_DATA_SIZE) {
        out_sz = MAX_TEST_RUN_DATA_SIZE;
    }

    enif_mutex_lock(res->lock);
    if (res->closed || res->obj == NULL) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_closed);
    }
    if (!res->loaded) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_not_loaded);
    }
    struct bpf_program *prog = bpf_object__find_program_by_name(res->obj, prog_name);
    if (prog == NULL) {
        enif_mutex_unlock(res->lock);
        return make_error(env, am_not_found);
    }
    int fd = bpf_program__fd(prog);
    if (fd < 0) {
        enif_mutex_unlock(res->lock);
        return make_errno_error(env, EBADF);
    }
    int dup_fd = fcntl(fd, F_DUPFD_CLOEXEC, 0);
    int dup_err = errno;
    enif_mutex_unlock(res->lock);
    if (dup_fd < 0) {
        return make_errno_error(env, dup_err);
    }

    unsigned char *out_buf = (unsigned char *)calloc(1, out_sz);
    if (out_buf == NULL) {
        close(dup_fd);
        return make_errno_error(env, ENOMEM);
    }

    LIBBPF_OPTS(bpf_test_run_opts, opts);
    opts.data_in = (data_in.size > 0) ? data_in.data : NULL;
    opts.data_size_in = (__u32)data_in.size;
    opts.data_out = out_buf;
    opts.data_size_out = (__u32)out_sz;
    opts.repeat = (int)repeat;
    if (has_cpu) {
        opts.flags = BPF_F_TEST_RUN_ON_CPU;
        opts.cpu = cpu_id;
    }

    int err = bpf_prog_test_run_opts(dup_fd, &opts);
    close(dup_fd);
    if (err != 0) {
        free(out_buf);
        return make_errno_error(env, -err);
    }

    size_t actual_out = (size_t)opts.data_size_out;
    if (actual_out > out_sz) {
        actual_out = out_sz;
    }
    ERL_NIF_TERM data_out_term = make_binary_from_bytes(env, out_buf, actual_out);
    free(out_buf);

    ERL_NIF_TERM out = enif_make_new_map(env);
    enif_make_map_put(env, out, am_retval, enif_make_uint(env, opts.retval), &out);
    enif_make_map_put(env, out, am_action, xdp_action_to_term(env, opts.retval), &out);
    enif_make_map_put(env, out, am_duration_ns, enif_make_uint(env, opts.duration), &out);
    enif_make_map_put(env, out, am_data_out, data_out_term, &out);
    return enif_make_tuple2(env, am_ok, out);
}

static ERL_NIF_TERM nif_link_info(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    LinkRes *lres = NULL;
    if (argc != 1 || !enif_get_resource(env, argv[0], link_res_type, (void **)&lres)) {
        return enif_make_badarg(env);
    }
    enif_mutex_lock(lres->lock);
    if (!link_is_open_locked(lres)) {
        enif_mutex_unlock(lres->lock);
        return make_error(env, am_closed);
    }
    int fd = link_get_fd_locked(lres);
    if (fd < 0) {
        enif_mutex_unlock(lres->lock);
        return make_errno_error(env, EBADF);
    }
    ERL_NIF_TERM out = query_link_info_fd(env, fd);
    enif_mutex_unlock(lres->lock);
    return out;
}

static ERL_NIF_TERM nif_link_info_by_id(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    unsigned int id = 0;
    if (argc != 1 || !enif_get_uint(env, argv[0], &id)) {
        return enif_make_badarg(env);
    }
    int fd = bpf_link_get_fd_by_id(id);
    if (fd < 0) {
        return make_errno_error(env, -fd);
    }
    ERL_NIF_TERM out = query_link_info_fd(env, fd);
    close(fd);
    return out;
}

static ERL_NIF_TERM list_ids_common(ErlNifEnv *env, int (*next_fn)(__u32, __u32 *)) {
    __u32 cur = 0;
    __u32 nxt = 0;
    ERL_NIF_TERM acc = enif_make_list(env, 0);
    while (1) {
        int err = next_fn(cur, &nxt);
        if (err == -ENOENT) {
            break;
        }
        if (err != 0) {
            return make_errno_error(env, -err);
        }
        acc = enif_make_list_cell(env, enif_make_uint(env, nxt), acc);
        cur = nxt;
    }
    ERL_NIF_TERM ordered;
    enif_make_reverse_list(env, acc, &ordered);
    return enif_make_tuple2(env, am_ok, ordered);
}

static ERL_NIF_TERM nif_list_prog_ids(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argv;
    if (argc != 0) {
        return enif_make_badarg(env);
    }
    return list_ids_common(env, bpf_prog_get_next_id);
}

static ERL_NIF_TERM nif_list_link_ids(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argv;
    if (argc != 0) {
        return enif_make_badarg(env);
    }
    return list_ids_common(env, bpf_link_get_next_id);
}

static ERL_NIF_TERM nif_list_map_ids(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argv;
    if (argc != 0) {
        return enif_make_badarg(env);
    }
    return list_ids_common(env, bpf_map_get_next_id);
}

/* ==================== OS Helpers (ifindex + memfd) ==================== */

static ERL_NIF_TERM nif_if_nametoindex(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    char ifname[IF_NAMESIZE];
    if (argc != 1 || !inspect_cstr_binary(env, argv[0], ifname, sizeof(ifname))) {
        return enif_make_badarg(env);
    }
    unsigned int idx = if_nametoindex(ifname);
    if (idx == 0) {
        return make_errno_error(env, errno ? errno : ENODEV);
    }
    return enif_make_tuple2(env, am_ok, enif_make_uint(env, idx));
}

static ERL_NIF_TERM nif_memfd_write(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    char name[128];
    ErlNifBinary data;
    if (argc != 2 ||
        !inspect_cstr_binary(env, argv[0], name, sizeof(name)) ||
        !enif_inspect_binary(env, argv[1], &data)) {
        return enif_make_badarg(env);
    }

    int fd = memfd_create(name, MFD_CLOEXEC);
    if (fd < 0) {
        return make_errno_error(env, errno);
    }

    size_t off = 0;
    while (off < data.size) {
        ssize_t n = write(fd, data.data + off, data.size - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            int saved = errno;
            close(fd);
            return make_errno_error(env, saved);
        }
        off += (size_t)n;
    }
    if (lseek(fd, 0, SEEK_SET) < 0) {
        int saved = errno;
        close(fd);
        return make_errno_error(env, saved);
    }

    MemfdRes *res = (MemfdRes *)enif_alloc_resource(memfd_res_type, sizeof(MemfdRes));
    if (res == NULL) {
        close(fd);
        return make_errno_error(env, ENOMEM);
    }
    res->lock = enif_mutex_create("refract_memfd");
    if (res->lock == NULL) {
        close(fd);
        res->fd = -1;
        enif_release_resource(res);
        return make_errno_error(env, ENOMEM);
    }
    res->fd = fd;

    char proc_path[128];
    snprintf(proc_path, sizeof(proc_path), "/proc/%d/fd/%d", (int)getpid(), fd);
    ERL_NIF_TERM res_term = enif_make_resource(env, res);
    enif_release_resource(res);
    return enif_make_tuple3(env, am_ok, res_term, make_binary_from_cstr(env, proc_path));
}

static ERL_NIF_TERM nif_memfd_close(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    MemfdRes *res = NULL;
    if (argc != 1 || !enif_get_resource(env, argv[0], memfd_res_type, (void **)&res)) {
        return enif_make_badarg(env);
    }
    enif_mutex_lock(res->lock);
    if (res->fd >= 0) {
        close(res->fd);
        res->fd = -1;
    }
    enif_mutex_unlock(res->lock);
    return am_ok;
}

/* ==================== Host Kernel Capability Probing ==================== */

static void parse_kernel_release_c(
    const char *rel,
    unsigned int *maj,
    unsigned int *min,
    unsigned int *pat
) {
    *maj = 0;
    *min = 0;
    *pat = 0;
    if (rel == NULL) {
        return;
    }
    char *end1 = NULL;
    unsigned long v1 = strtoul(rel, &end1, 10);
    if (end1 == rel) {
        return;
    }
    *maj = (v1 <= UINT_MAX) ? (unsigned int)v1 : UINT_MAX;
    if (*end1 != '.') {
        return;
    }
    char *end2 = NULL;
    unsigned long v2 = strtoul(end1 + 1, &end2, 10);
    if (end2 == end1 + 1) {
        return;
    }
    *min = (v2 <= UINT_MAX) ? (unsigned int)v2 : UINT_MAX;
    if (*end2 != '.') {
        return;
    }
    char *end3 = NULL;
    unsigned long v3 = strtoul(end2 + 1, &end3, 10);
    if (end3 == end2 + 1) {
        return;
    }
    *pat = (v3 <= UINT_MAX) ? (unsigned int)v3 : UINT_MAX;
}

static int kernel_ver_at_least(
    unsigned int maj,
    unsigned int min,
    unsigned int req_maj,
    unsigned int req_min
) {
    return (maj > req_maj) || (maj == req_maj && min >= req_min);
}

static int probe_bpf_jit_via_prog(void) {
    struct bpf_insn insns[2] = {
        {.code = BPF_ALU64 | BPF_MOV | BPF_K, .dst_reg = BPF_REG_0, .src_reg = 0, .off = 0, .imm = 0},
        {.code = BPF_JMP | BPF_EXIT, .dst_reg = 0, .src_reg = 0, .off = 0, .imm = 0},
    };
    int fd = bpf_prog_load(BPF_PROG_TYPE_SOCKET_FILTER, NULL, "GPL", insns, 2, NULL);
    if (fd < 0) {
        return 0;
    }
    struct bpf_prog_info info;
    memset(&info, 0, sizeof(info));
    __u32 info_len = sizeof(info);
    int enabled = 0;
    if (bpf_prog_get_info_by_fd(fd, &info, &info_len) == 0 && info.jited_prog_len > 0) {
        enabled = 1;
    }
    close(fd);
    return enabled;
}

static int read_bpf_jit_enable(void) {
    FILE *fp = fopen("/proc/sys/net/core/bpf_jit_enable", "r");
    if (fp == NULL) {
        /* /proc/sys/net/core/bpf_jit_enable is init_net-only; probe live JIT in non-init netns */
        return probe_bpf_jit_via_prog();
    }
    char buf[32];
    int enabled = 0;
    if (fgets(buf, sizeof(buf), fp) != NULL) {
        char *end = NULL;
        long val = strtol(buf, &end, 10);
        if (end != buf && val > 0) {
            enabled = 1;
        }
    }
    fclose(fp);
    return enabled;
}

static uint64_t read_proc_cap_eff(void) {
    FILE *fp = fopen("/proc/self/status", "r");
    if (fp == NULL) {
        return 0;
    }
    char line[256];
    uint64_t cap_eff = 0;
    int at_line_start = 1;
    while (fgets(line, sizeof(line), fp) != NULL) {
        if (at_line_start && strncmp(line, "CapEff:", 7) == 0) {
            const char *p = line + 7;
            while (*p == ' ' || *p == '\t') {
                p++;
            }
            char *end = NULL;
            unsigned long long parsed = strtoull(p, &end, 16);
            if (end != p) {
                cap_eff = (uint64_t)parsed;
            }
            break;
        }
        at_line_start = (strchr(line, '\n') != NULL);
    }
    fclose(fp);
    return cap_eff;
}

static int probe_map_supported(
    enum bpf_map_type mtype,
    unsigned int kmaj,
    unsigned int kmin,
    unsigned int req_maj,
    unsigned int req_min
) {
    int rc = libbpf_probe_bpf_map_type(mtype, NULL);
    if (rc == 1) {
        return 1;
    }
    if (rc == 0) {
        return 0;
    }
    return kernel_ver_at_least(kmaj, kmin, req_maj, req_min);
}

static int probe_prog_supported(
    enum bpf_prog_type ptype,
    unsigned int kmaj,
    unsigned int kmin,
    unsigned int req_maj,
    unsigned int req_min
) {
    int rc = libbpf_probe_bpf_prog_type(ptype, NULL);
    if (rc == 1) {
        return 1;
    }
    if (rc == 0) {
        return 0;
    }
    return kernel_ver_at_least(kmaj, kmin, req_maj, req_min);
}

static int lsm_bpf_enabled(void) {
    FILE *fp = fopen("/sys/kernel/security/lsm", "r");
    if (fp == NULL) {
        return 0;
    }
    char buf[1024];
    size_t n = fread(buf, 1, sizeof(buf) - 1, fp);
    fclose(fp);
    buf[n] = '\0';

    const char *p = buf;
    while (*p != '\0') {
        while (*p == ',' || *p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') {
            p++;
        }
        const char *start = p;
        while (*p != '\0' && *p != ',' && *p != ' ' && *p != '\t' && *p != '\r' && *p != '\n') {
            p++;
        }
        if ((size_t)(p - start) == 3u && memcmp(start, "bpf", 3) == 0) {
            return 1;
        }
    }
    return 0;
}

static ERL_NIF_TERM nif_probe_capabilities(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    (void)argv;
    if (argc != 0) {
        return enif_make_badarg(env);
    }

    struct utsname uts;
    memset(&uts, 0, sizeof(uts));
    if (uname(&uts) != 0) {
        return make_errno_error(env, errno);
    }

    unsigned int kmaj = 0;
    unsigned int kmin = 0;
    unsigned int kpat = 0;
    parse_kernel_release_c(uts.release, &kmaj, &kmin, &kpat);

    int btf_ok = (access("/sys/kernel/btf/vmlinux", R_OK) == 0);
    int jit_ok = read_bpf_jit_enable();
    unsigned int euid = (unsigned int)geteuid();
    uint64_t cap_eff = read_proc_cap_eff();
    int has_cap_net_admin = (cap_eff & (1ULL << 12)) != 0;
    int has_cap_sys_admin = (cap_eff & (1ULL << 21)) != 0;
    int has_cap_perfmon = (cap_eff & (1ULL << 38)) != 0;
    int has_cap_bpf = (cap_eff & (1ULL << 39)) != 0;

    ERL_NIF_TERM rlimit_soft = am_nil;
    ERL_NIF_TERM rlimit_hard = am_nil;
    struct rlimit rl;
    if (getrlimit(RLIMIT_MEMLOCK, &rl) == 0) {
        rlimit_soft = (rl.rlim_cur == RLIM_INFINITY)
                          ? am_infinity
                          : enif_make_uint64(env, (uint64_t)rl.rlim_cur);
        rlimit_hard = (rl.rlim_max == RLIM_INFINITY)
                          ? am_infinity
                          : enif_make_uint64(env, (uint64_t)rl.rlim_max);
    }
    ERL_NIF_TERM rlimit_map = enif_make_new_map(env);
    enif_make_map_put(env, rlimit_map, am_soft, rlimit_soft, &rlimit_map);
    enif_make_map_put(env, rlimit_map, am_hard, rlimit_hard, &rlimit_map);

    int token_ok = kernel_ver_at_least(kmaj, kmin, 6, 9);

    ERL_NIF_TERM maps_feat = enif_make_new_map(env);
    enif_make_map_put(
        env, maps_feat, am_array,
        probe_map_supported(BPF_MAP_TYPE_ARRAY, kmaj, kmin, 3, 19) ? am_true : am_false,
        &maps_feat);
    enif_make_map_put(
        env, maps_feat, am_hash,
        probe_map_supported(BPF_MAP_TYPE_HASH, kmaj, kmin, 3, 19) ? am_true : am_false,
        &maps_feat);
    enif_make_map_put(
        env, maps_feat, am_lru_hash,
        probe_map_supported(BPF_MAP_TYPE_LRU_HASH, kmaj, kmin, 4, 10) ? am_true : am_false,
        &maps_feat);
    enif_make_map_put(
        env, maps_feat, am_percpu_array,
        probe_map_supported(BPF_MAP_TYPE_PERCPU_ARRAY, kmaj, kmin, 4, 6) ? am_true : am_false,
        &maps_feat);
    enif_make_map_put(
        env, maps_feat, am_percpu_hash,
        probe_map_supported(BPF_MAP_TYPE_PERCPU_HASH, kmaj, kmin, 4, 6) ? am_true : am_false,
        &maps_feat);
    enif_make_map_put(
        env, maps_feat, am_lpm_trie,
        probe_map_supported(BPF_MAP_TYPE_LPM_TRIE, kmaj, kmin, 4, 11) ? am_true : am_false,
        &maps_feat);
    enif_make_map_put(
        env, maps_feat, am_ringbuf,
        probe_map_supported(BPF_MAP_TYPE_RINGBUF, kmaj, kmin, 5, 8) ? am_true : am_false,
        &maps_feat);
    enif_make_map_put(
        env, maps_feat, am_prog_array,
        probe_map_supported(BPF_MAP_TYPE_PROG_ARRAY, kmaj, kmin, 4, 2) ? am_true : am_false,
        &maps_feat);
    enif_make_map_put(
        env, maps_feat, am_stack_trace,
        probe_map_supported(BPF_MAP_TYPE_STACK_TRACE, kmaj, kmin, 4, 6) ? am_true : am_false,
        &maps_feat);

    ERL_NIF_TERM progs_feat = enif_make_new_map(env);
    enif_make_map_put(
        env, progs_feat, am_xdp,
        probe_prog_supported(BPF_PROG_TYPE_XDP, kmaj, kmin, 4, 8) ? am_true : am_false,
        &progs_feat);
    enif_make_map_put(
        env, progs_feat, am_sched_cls,
        probe_prog_supported(BPF_PROG_TYPE_SCHED_CLS, kmaj, kmin, 4, 1) ? am_true : am_false,
        &progs_feat);
    enif_make_map_put(
        env, progs_feat, am_cgroup_skb,
        probe_prog_supported(BPF_PROG_TYPE_CGROUP_SKB, kmaj, kmin, 4, 10) ? am_true : am_false,
        &progs_feat);
    enif_make_map_put(
        env, progs_feat, am_tracepoint,
        probe_prog_supported(BPF_PROG_TYPE_TRACEPOINT, kmaj, kmin, 4, 7) ? am_true : am_false,
        &progs_feat);
    enif_make_map_put(
        env, progs_feat, am_kprobe,
        probe_prog_supported(BPF_PROG_TYPE_KPROBE, kmaj, kmin, 4, 1) ? am_true : am_false,
        &progs_feat);
    enif_make_map_put(
        env, progs_feat, am_tracing,
        (btf_ok && probe_prog_supported(BPF_PROG_TYPE_TRACING, kmaj, kmin, 5, 5)) ? am_true : am_false,
        &progs_feat);
    enif_make_map_put(
        env, progs_feat, am_lsm,
        (btf_ok && lsm_bpf_enabled() && probe_prog_supported(BPF_PROG_TYPE_LSM, kmaj, kmin, 5, 7))
            ? am_true
            : am_false,
        &progs_feat);
    enif_make_map_put(
        env, progs_feat, am_raw_tracepoint,
        probe_prog_supported(BPF_PROG_TYPE_RAW_TRACEPOINT, kmaj, kmin, 4, 17) ? am_true : am_false,
        &progs_feat);
    enif_make_map_put(
        env, progs_feat, am_ext,
        (btf_ok && probe_prog_supported(BPF_PROG_TYPE_EXT, kmaj, kmin, 5, 6)) ? am_true : am_false,
        &progs_feat);

    ERL_NIF_TERM links_feat = enif_make_new_map(env);
    enif_make_map_put(
        env, links_feat, am_xdp_link,
        kernel_ver_at_least(kmaj, kmin, 5, 9) ? am_true : am_false, &links_feat);
    enif_make_map_put(
        env, links_feat, am_tcx,
        kernel_ver_at_least(kmaj, kmin, 6, 6) ? am_true : am_false, &links_feat);
    enif_make_map_put(
        env, links_feat, am_cgroup_link,
        kernel_ver_at_least(kmaj, kmin, 5, 7) ? am_true : am_false, &links_feat);
    enif_make_map_put(
        env, links_feat, am_link_update,
        kernel_ver_at_least(kmaj, kmin, 5, 7) ? am_true : am_false, &links_feat);
    enif_make_map_put(
        env, links_feat, am_lookup_batch,
        kernel_ver_at_least(kmaj, kmin, 5, 6) ? am_true : am_false, &links_feat);
    enif_make_map_put(
        env, links_feat, am_enable_stats,
        kernel_ver_at_least(kmaj, kmin, 5, 8) ? am_true : am_false, &links_feat);

    ERL_NIF_TERM kver_tuple = enif_make_tuple3(
        env,
        enif_make_uint(env, kmaj),
        enif_make_uint(env, kmin),
        enif_make_uint(env, kpat)
    );

    ERL_NIF_TERM out = enif_make_new_map(env);
    enif_make_map_put(env, out, am_platform, am_linux, &out);
    enif_make_map_put(env, out, am_supported, am_true, &out);
    enif_make_map_put(env, out, am_kernel_release, make_binary_from_cstr(env, uts.release), &out);
    enif_make_map_put(env, out, am_kernel_version, kver_tuple, &out);
    enif_make_map_put(env, out, am_btf_available, btf_ok ? am_true : am_false, &out);
    enif_make_map_put(env, out, am_jit_enabled, jit_ok ? am_true : am_false, &out);
    enif_make_map_put(env, out, am_euid, enif_make_uint(env, euid), &out);
    enif_make_map_put(env, out, am_cap_eff, enif_make_uint64(env, cap_eff), &out);
    enif_make_map_put(env, out, am_cap_bpf, has_cap_bpf ? am_true : am_false, &out);
    enif_make_map_put(env, out, am_cap_net_admin, has_cap_net_admin ? am_true : am_false, &out);
    enif_make_map_put(env, out, am_cap_perfmon, has_cap_perfmon ? am_true : am_false, &out);
    enif_make_map_put(env, out, am_cap_sys_admin, has_cap_sys_admin ? am_true : am_false, &out);
    enif_make_map_put(env, out, am_rlimit_memlock, rlimit_map, &out);
    enif_make_map_put(env, out, am_bpf_token_supported, token_ok ? am_true : am_false, &out);
    enif_make_map_put(env, out, am_maps, maps_feat, &out);
    enif_make_map_put(env, out, am_progs, progs_feat, &out);
    enif_make_map_put(env, out, am_links, links_feat, &out);

    return enif_make_tuple2(env, am_ok, out);
}

/* ==================== NIF Load & Export Table ==================== */

static int on_load(ErlNifEnv *env, void **priv_data, ERL_NIF_TERM load_info) {
    (void)priv_data;
    (void)load_info;

    am_ok = enif_make_atom(env, "ok");
    am_error = enif_make_atom(env, "error");
    am_true = enif_make_atom(env, "true");
    am_false = enif_make_atom(env, "false");
    am_nil = enif_make_atom(env, "nil");
    am_undefined = enif_make_atom(env, "undefined");
    am_closed = enif_make_atom(env, "closed");
    am_already_loaded = enif_make_atom(env, "already_loaded");
    am_not_loaded = enif_make_atom(env, "not_loaded");
    am_not_found = enif_make_atom(env, "not_found");
    am_bad_size = enif_make_atom(env, "bad_size");
    am_ingress = enif_make_atom(env, "ingress");
    am_egress = enif_make_atom(env, "egress");
    am_default = enif_make_atom(env, "default");
    am_native = enif_make_atom(env, "native");
    am_generic = enif_make_atom(env, "generic");
    am_hw = enif_make_atom(env, "hw");
    am_first = enif_make_atom(env, "first");
    am_last = enif_make_atom(env, "last");
    am_before = enif_make_atom(env, "before");
    am_after = enif_make_atom(env, "after");

    am_object = enif_make_atom(env, "object");
    am_programs = enif_make_atom(env, "programs");
    am_maps = enif_make_atom(env, "maps");
    am_internal_maps = enif_make_atom(env, "internal_maps");
    am_object_name = enif_make_atom(env, "object_name");
    am_pin_root_path = enif_make_atom(env, "pin_root_path");
    am_bpf_token_path = enif_make_atom(env, "bpf_token_path");
    am_relaxed_maps = enif_make_atom(env, "relaxed_maps");
    am_kernel_log_level = enif_make_atom(env, "kernel_log_level");
    am_kernel_log_size = enif_make_atom(env, "kernel_log_size");
    am_map_name = enif_make_atom(env, "map_name");
    am_offset = enif_make_atom(env, "offset");
    am_size = enif_make_atom(env, "size");
    am_readonly = enif_make_atom(env, "readonly");
    am_bool = enif_make_atom(env, "bool");
    am_u8 = enif_make_atom(env, "u8");
    am_u16 = enif_make_atom(env, "u16");
    am_u32 = enif_make_atom(env, "u32");
    am_u64 = enif_make_atom(env, "u64");
    am_i8 = enif_make_atom(env, "i8");
    am_i16 = enif_make_atom(env, "i16");
    am_i32 = enif_make_atom(env, "i32");
    am_i64 = enif_make_atom(env, "i64");
    am_be16 = enif_make_atom(env, "be16");
    am_be32 = enif_make_atom(env, "be32");
    am_be64 = enif_make_atom(env, "be64");
    am_string = enif_make_atom(env, "string");
    am_bytes = enif_make_atom(env, "bytes");
    am_retprobe = enif_make_atom(env, "retprobe");
    am_bpf_cookie = enif_make_atom(env, "bpf_cookie");
    am_func_name = enif_make_atom(env, "func_name");
    am_func_offset = enif_make_atom(env, "func_offset");
    am_ref_ctr_offset = enif_make_atom(env, "ref_ctr_offset");
    am_id = enif_make_atom(env, "id");
    am_tag = enif_make_atom(env, "tag");
    am_name = enif_make_atom(env, "name");
    am_type = enif_make_atom(env, "type");
    am_type_id = enif_make_atom(env, "type_id");
    am_run_cnt = enif_make_atom(env, "run_cnt");
    am_run_time_ns = enif_make_atom(env, "run_time_ns");
    am_recursion_misses = enif_make_atom(env, "recursion_misses");
    am_verified_insns = enif_make_atom(env, "verified_insns");
    am_xlated_prog_len = enif_make_atom(env, "xlated_prog_len");
    am_jited_prog_len = enif_make_atom(env, "jited_prog_len");
    am_btf_id = enif_make_atom(env, "btf_id");
    am_gpl_compatible = enif_make_atom(env, "gpl_compatible");
    am_load_time_ns = enif_make_atom(env, "load_time_ns");
    am_created_by_uid = enif_make_atom(env, "created_by_uid");
    am_map_ids = enif_make_atom(env, "map_ids");
    am_prog_id = enif_make_atom(env, "prog_id");
    am_key_size = enif_make_atom(env, "key_size");
    am_value_size = enif_make_atom(env, "value_size");
    am_max_entries = enif_make_atom(env, "max_entries");

    am_platform = enif_make_atom(env, "platform");
    am_linux = enif_make_atom(env, "linux");
    am_supported = enif_make_atom(env, "supported");
    am_kernel_release = enif_make_atom(env, "kernel_release");
    am_kernel_version = enif_make_atom(env, "kernel_version");
    am_btf_available = enif_make_atom(env, "btf_available");
    am_jit_enabled = enif_make_atom(env, "jit_enabled");
    am_euid = enif_make_atom(env, "euid");
    am_cap_eff = enif_make_atom(env, "cap_eff");
    am_cap_bpf = enif_make_atom(env, "cap_bpf");
    am_cap_net_admin = enif_make_atom(env, "cap_net_admin");
    am_cap_perfmon = enif_make_atom(env, "cap_perfmon");
    am_cap_sys_admin = enif_make_atom(env, "cap_sys_admin");
    am_rlimit_memlock = enif_make_atom(env, "rlimit_memlock");
    am_soft = enif_make_atom(env, "soft");
    am_hard = enif_make_atom(env, "hard");
    am_infinity = enif_make_atom(env, "infinity");
    am_bpf_token_supported = enif_make_atom(env, "bpf_token_supported");
    am_progs = enif_make_atom(env, "progs");
    am_links = enif_make_atom(env, "links");
    am_array = enif_make_atom(env, "array");
    am_hash = enif_make_atom(env, "hash");
    am_lru_hash = enif_make_atom(env, "lru_hash");
    am_percpu_array = enif_make_atom(env, "percpu_array");
    am_percpu_hash = enif_make_atom(env, "percpu_hash");
    am_lpm_trie = enif_make_atom(env, "lpm_trie");
    am_ringbuf = enif_make_atom(env, "ringbuf");
    am_prog_array = enif_make_atom(env, "prog_array");
    am_stack_trace = enif_make_atom(env, "stack_trace");
    am_xdp = enif_make_atom(env, "xdp");
    am_sched_cls = enif_make_atom(env, "sched_cls");
    am_cgroup_skb = enif_make_atom(env, "cgroup_skb");
    am_tracepoint = enif_make_atom(env, "tracepoint");
    am_kprobe = enif_make_atom(env, "kprobe");
    am_tracing = enif_make_atom(env, "tracing");
    am_lsm = enif_make_atom(env, "lsm");
    am_raw_tracepoint = enif_make_atom(env, "raw_tracepoint");
    am_ext = enif_make_atom(env, "ext");
    am_xdp_link = enif_make_atom(env, "xdp_link");
    am_tcx = enif_make_atom(env, "tcx");
    am_cgroup_link = enif_make_atom(env, "cgroup_link");
    am_link_update = enif_make_atom(env, "link_update");
    am_lookup_batch = enif_make_atom(env, "lookup_batch");
    am_enable_stats = enif_make_atom(env, "enable_stats");
    am_repeat = enif_make_atom(env, "repeat");
    am_data_out_size = enif_make_atom(env, "data_out_size");
    am_cpu = enif_make_atom(env, "cpu");
    am_retval = enif_make_atom(env, "retval");
    am_action = enif_make_atom(env, "action");
    am_duration_ns = enif_make_atom(env, "duration_ns");
    am_data_out = enif_make_atom(env, "data_out");
    am_aborted = enif_make_atom(env, "aborted");
    am_drop = enif_make_atom(env, "drop");
    am_pass = enif_make_atom(env, "pass");
    am_tx = enif_make_atom(env, "tx");
    am_redirect = enif_make_atom(env, "redirect");
    am_raw = enif_make_atom(env, "raw");
    am_xlated = enif_make_atom(env, "xlated");
    am_jited = enif_make_atom(env, "jited");

    object_res_type = enif_open_resource_type(
        env, NULL, "refract_object", object_dtor, ERL_NIF_RT_CREATE | ERL_NIF_RT_TAKEOVER, NULL);
    link_res_type = enif_open_resource_type(
        env, NULL, "refract_link", link_dtor, ERL_NIF_RT_CREATE | ERL_NIF_RT_TAKEOVER, NULL);
    ErlNifResourceTypeInit rb_init = {
        .dtor = ringbuf_dtor,
        .stop = ringbuf_stop,
        .down = ringbuf_down,
        .members = 3,
        .dyncall = NULL
    };
    ringbuf_res_type = enif_open_resource_type_x(
        env, "refract_ringbuf", &rb_init, ERL_NIF_RT_CREATE | ERL_NIF_RT_TAKEOVER, NULL);
    stats_res_type = enif_open_resource_type(
        env, NULL, "refract_stats", stats_dtor, ERL_NIF_RT_CREATE | ERL_NIF_RT_TAKEOVER, NULL);
    memfd_res_type = enif_open_resource_type(
        env, NULL, "refract_memfd", memfd_dtor, ERL_NIF_RT_CREATE | ERL_NIF_RT_TAKEOVER, NULL);
    pinned_map_res_type = enif_open_resource_type(
        env, NULL, "refract_pinned_map", pinned_map_dtor, ERL_NIF_RT_CREATE | ERL_NIF_RT_TAKEOVER, NULL);

    if (!object_res_type || !link_res_type || !ringbuf_res_type || !stats_res_type ||
        !memfd_res_type || !pinned_map_res_type) {
        return -1;
    }

    libbpf_set_print(libbpf_print_cb);
    return 0;
}

static ErlNifFunc nif_funcs[] = {
    {"probe_capabilities", 0, nif_probe_capabilities, ERL_NIF_DIRTY_JOB_IO_BOUND},
    {"object_open_mem", 2, nif_object_open_mem, ERL_NIF_DIRTY_JOB_IO_BOUND},
    {"object_close", 1, nif_object_close, 0},
    {"map_reuse_fd", 3, nif_map_reuse_fd, 0},
    {"object_load", 1, nif_object_load, ERL_NIF_DIRTY_JOB_IO_BOUND},
    {"prog_fd", 2, nif_prog_fd, 0},
    {"prog_set_autoload", 3, nif_prog_set_autoload, 0},
    {"prog_set_attach_target", 4, nif_prog_set_attach_target, 0},
    {"object_globals_info", 1, nif_object_globals_info, 0},
    {"map_initial_value", 2, nif_map_initial_value, 0},
    {"map_set_initial_value", 3, nif_map_set_initial_value, 0},
    {"attach_xdp", 3, nif_attach_xdp, ERL_NIF_DIRTY_JOB_IO_BOUND},
    {"attach_xdp_opts", 4, nif_attach_xdp_opts, ERL_NIF_DIRTY_JOB_IO_BOUND},
    {"attach_tcx", 4, nif_attach_tcx, ERL_NIF_DIRTY_JOB_IO_BOUND},
    {"attach_tcx_opts", 6, nif_attach_tcx_opts, ERL_NIF_DIRTY_JOB_IO_BOUND},
    {"attach_tracepoint", 4, nif_attach_tracepoint, ERL_NIF_DIRTY_JOB_IO_BOUND},
    {"attach_cgroup", 3, nif_attach_cgroup, ERL_NIF_DIRTY_JOB_IO_BOUND},
    {"attach_auto", 2, nif_attach_auto, ERL_NIF_DIRTY_JOB_IO_BOUND},
    {"attach_kprobe", 4, nif_attach_kprobe, ERL_NIF_DIRTY_JOB_IO_BOUND},
    {"attach_uprobe", 5, nif_attach_uprobe, ERL_NIF_DIRTY_JOB_IO_BOUND},
    {"attach_raw_tracepoint", 3, nif_attach_raw_tracepoint, ERL_NIF_DIRTY_JOB_IO_BOUND},
    {"link_read_iter", 2, nif_link_read_iter, ERL_NIF_DIRTY_JOB_IO_BOUND},
    {"link_update_program", 3, nif_link_update_program, ERL_NIF_DIRTY_JOB_IO_BOUND},
    {"link_destroy", 1, nif_link_destroy, ERL_NIF_DIRTY_JOB_IO_BOUND},
    {"link_pin", 2, nif_link_pin, ERL_NIF_DIRTY_JOB_IO_BOUND},
    {"link_unpin", 2, nif_link_unpin, ERL_NIF_DIRTY_JOB_IO_BOUND},
    {"link_open_pinned", 1, nif_link_open_pinned, ERL_NIF_DIRTY_JOB_IO_BOUND},
    {"link_pin_path", 1, nif_link_pin_path, 0},
    {"num_possible_cpus", 0, nif_num_possible_cpus, 0},
    {"map_fd", 2, nif_map_fd, 0},
    {"map_info", 2, nif_map_info, 0},
    {"map_lookup", 3, nif_map_lookup, 0},
    {"map_update", 5, nif_map_update, 0},
    {"map_delete", 3, nif_map_delete, 0},
    {"map_lookup_percpu", 3, nif_map_lookup_percpu, 0},
    {"map_lookup_percpu_sum_u64", 3, nif_map_lookup_percpu_sum_u64, 0},
    {"map_update_percpu", 5, nif_map_update_percpu, 0},
    {"map_pin", 3, nif_map_pin, ERL_NIF_DIRTY_JOB_IO_BOUND},
    {"map_unpin", 3, nif_map_unpin, ERL_NIF_DIRTY_JOB_IO_BOUND},
    {"map_open_pinned", 1, nif_map_open_pinned, ERL_NIF_DIRTY_JOB_IO_BOUND},
    {"pinned_map_close", 1, nif_pinned_map_close, 0},
    {"pinned_map_fd", 1, nif_pinned_map_fd, 0},
    {"pinned_map_info", 1, nif_pinned_map_info, 0},
    {"pinned_map_lookup", 2, nif_pinned_map_lookup, 0},
    {"pinned_map_update", 4, nif_pinned_map_update, 0},
    {"pinned_map_delete", 2, nif_pinned_map_delete, 0},
    {"pinned_map_lookup_percpu", 2, nif_pinned_map_lookup_percpu, 0},
    {"pinned_map_lookup_percpu_sum_u64", 2, nif_pinned_map_lookup_percpu_sum_u64, 0},
    {"pinned_map_update_percpu", 4, nif_pinned_map_update_percpu, 0},
    {"map_put_prog", 4, nif_map_put_prog, 0},
    {"pinned_map_put_prog", 3, nif_pinned_map_put_prog, 0},
    {"map_lookup_batch", 4, nif_map_lookup_batch, ERL_NIF_DIRTY_JOB_IO_BOUND},
    {"pinned_map_lookup_batch", 3, nif_pinned_map_lookup_batch, ERL_NIF_DIRTY_JOB_IO_BOUND},
    {"ringbuf_open", 2, nif_ringbuf_open, 0},
    {"ringbuf_open_pinned", 1, nif_ringbuf_open_pinned, 0},
    {"ringbuf_map_fd", 1, nif_ringbuf_map_fd, 0},
    {"ringbuf_select", 2, nif_ringbuf_select, 0},
    {"ringbuf_consume", 2, nif_ringbuf_consume, 0},
    {"ringbuf_consume_packed", 3, nif_ringbuf_consume_packed, 0},
    {"ringbuf_close", 1, nif_ringbuf_close, 0},
    {"enable_runtime_stats", 0, nif_enable_runtime_stats, 0},
    {"disable_runtime_stats", 1, nif_disable_runtime_stats, 0},
    {"prog_info", 2, nif_prog_info, 0},
    {"prog_info_by_id", 1, nif_prog_info_by_id, 0},
    {"prog_dump", 2, nif_prog_dump, ERL_NIF_DIRTY_JOB_IO_BOUND},
    {"prog_dump_by_id", 1, nif_prog_dump_by_id, ERL_NIF_DIRTY_JOB_IO_BOUND},
    {"prog_test_run", 4, nif_prog_test_run, ERL_NIF_DIRTY_JOB_IO_BOUND},
    {"link_info", 1, nif_link_info, 0},
    {"link_info_by_id", 1, nif_link_info_by_id, 0},
    {"list_prog_ids", 0, nif_list_prog_ids, 0},
    {"list_link_ids", 0, nif_list_link_ids, 0},
    {"list_map_ids", 0, nif_list_map_ids, 0},
    {"if_nametoindex", 1, nif_if_nametoindex, 0},
    {"memfd_write", 2, nif_memfd_write, 0},
    {"memfd_close", 1, nif_memfd_close, 0}
};

ERL_NIF_INIT(Elixir.Refract.Native, nif_funcs, on_load, NULL, NULL, NULL)
