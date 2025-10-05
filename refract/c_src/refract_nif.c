#define _GNU_SOURCE

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <erl_nif.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <net/if.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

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

/* Map keys */
static ERL_NIF_TERM am_object;
static ERL_NIF_TERM am_programs;
static ERL_NIF_TERM am_maps;
static ERL_NIF_TERM am_object_name;
static ERL_NIF_TERM am_pin_root_path;
static ERL_NIF_TERM am_relaxed_maps;
static ERL_NIF_TERM am_kernel_log_level;
static ERL_NIF_TERM am_kernel_log_size;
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
    int pinned;
} LinkRes;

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
    bool has_obj_name = false;
    bool has_pin_root = false;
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
    struct bpf_map *map;
    bpf_object__for_each_map(map, obj) {
        const char *mname = bpf_map__name(map);
        map_list = enif_make_list_cell(env, make_binary_from_cstr(env, mname), map_list);
    }
    ERL_NIF_TERM map_list_rev;
    enif_make_reverse_list(env, map_list, &map_list_rev);

    ERL_NIF_TERM obj_term = enif_make_resource(env, res);
    enif_release_resource(res);

    ERL_NIF_TERM out_map = enif_make_new_map(env);
    enif_make_map_put(env, out_map, am_object, obj_term, &out_map);
    enif_make_map_put(env, out_map, am_programs, prog_list_rev, &out_map);
    enif_make_map_put(env, out_map, am_maps, map_list_rev, &out_map);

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
    if (lres->link == NULL) {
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
    int err = bpf_link__update_program(lres->link, new_prog);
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
    if (lres->link == NULL) {
        enif_mutex_unlock(lres->lock);
        return am_ok;
    }
    struct bpf_link *link = lres->link;
    int pinned = lres->pinned;
    lres->link = NULL;
    lres->pinned = 0;
    if (pinned && bpf_link__fd(link) < 0) {
        bpf_link__disconnect(link);
    }
    int err = bpf_link__destroy(link);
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
    if (lres->link == NULL) {
        enif_mutex_unlock(lres->lock);
        return make_error(env, am_closed);
    }
    int err = bpf_link__pin(lres->link, path);
    if (err == 0) {
        lres->pinned = 1;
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
    if (lres->link == NULL) {
        enif_mutex_unlock(lres->lock);
        return make_error(env, am_closed);
    }

    const char *cur_pin = bpf_link__pin_path(lres->link);
    int err = 0;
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
    if (lres->link == NULL) {
        enif_mutex_unlock(lres->lock);
        return make_error(env, am_closed);
    }
    const char *p = bpf_link__pin_path(lres->link);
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
        __u32 count = (remain < batch_size) ? remain : batch_size;
        int err = bpf_map_lookup_batch(dup_fd, in_batch, out_batch, keys, vals, &count, NULL);
        if (err == 0 || err == -ENOENT) {
            for (__u32 i = 0; i < count; i++) {
                ERL_NIF_TERM kterm = make_binary_from_bytes(env, keys + (size_t)i * ksz, ksz);
                ERL_NIF_TERM vterm = make_binary_from_bytes(env, vals + (size_t)i * eff_vsz, eff_vsz);
                acc = enif_make_list_cell(env, enif_make_tuple2(env, kterm, vterm), acc);
            }
            collected += count;
            if (err == -ENOENT || count == 0) {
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

static ERL_NIF_TERM nif_link_info(ErlNifEnv *env, int argc, const ERL_NIF_TERM argv[]) {
    LinkRes *lres = NULL;
    if (argc != 1 || !enif_get_resource(env, argv[0], link_res_type, (void **)&lres)) {
        return enif_make_badarg(env);
    }
    enif_mutex_lock(lres->lock);
    if (lres->link == NULL) {
        enif_mutex_unlock(lres->lock);
        return make_error(env, am_closed);
    }
    int fd = bpf_link__fd(lres->link);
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

    am_object = enif_make_atom(env, "object");
    am_programs = enif_make_atom(env, "programs");
    am_maps = enif_make_atom(env, "maps");
    am_object_name = enif_make_atom(env, "object_name");
    am_pin_root_path = enif_make_atom(env, "pin_root_path");
    am_relaxed_maps = enif_make_atom(env, "relaxed_maps");
    am_kernel_log_level = enif_make_atom(env, "kernel_log_level");
    am_kernel_log_size = enif_make_atom(env, "kernel_log_size");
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
    {"object_open_mem", 2, nif_object_open_mem, ERL_NIF_DIRTY_JOB_IO_BOUND},
    {"object_close", 1, nif_object_close, 0},
    {"map_reuse_fd", 3, nif_map_reuse_fd, 0},
    {"object_load", 1, nif_object_load, ERL_NIF_DIRTY_JOB_IO_BOUND},
    {"attach_xdp", 3, nif_attach_xdp, ERL_NIF_DIRTY_JOB_IO_BOUND},
    {"attach_tcx", 4, nif_attach_tcx, ERL_NIF_DIRTY_JOB_IO_BOUND},
    {"attach_tracepoint", 4, nif_attach_tracepoint, ERL_NIF_DIRTY_JOB_IO_BOUND},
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
    {"map_lookup_batch", 4, nif_map_lookup_batch, ERL_NIF_DIRTY_JOB_IO_BOUND},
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
