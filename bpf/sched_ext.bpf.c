#include "vmlinux.h"

#include <errno.h>

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char _license[] SEC("license") = "GPL";

/*
 * Specify a sibling CPU relationship for a specific scheduling domain.
 */
struct domain_arg {
	__s32 lvl_id;
	__s32 cpu_id;
	__s32 sibling_cpu_id;
};

/*
 * Per-task local storage.
 *
 * This contain all the per-task information used internally by the BPF code.
 */
struct task_ctx {
	// primary cpumask
	struct bpf_cpumask __kptr *cpumask;

	// L2 cache cpumask for scheduling domains.
	struct bpf_cpumask __kptr *l2_cpumask;

	// LLC cpumask for scheduling domains.
	struct bpf_cpumask __kptr *llc_cpumask;

	/*
   * Voluntary context switches metrics.
   */
	__u64 nvcsw;
	__u64 nvcsw_ts;
	__u64 avg_nvcsw;

	/*
   * Task's average used time slice.
   */
	__u64 avg_runtime;
	__u64 sum_runtime;
	__u64 last_run_at;

	/*
   * Task's deadline.
   */
	__u64 deadline;
};

/* Map that contains task-local storage. */
struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, struct task_ctx);
} task_ctx_stor SEC(".maps");

/*
 * Per-CPU context.
 */
struct cpu_ctx {
	__u64 tot_runtime;
	__u64 prev_runtime;
	__u64 last_running;

	struct bpf_cpumask __kptr *l2_cpumask;
	struct bpf_cpumask __kptr *llc_cpumask;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__type(key, __u32);
	__type(value, struct cpu_ctx);
	__uint(max_entries, 1);
} cpu_ctx_stor SEC(".maps");

/*
 * Allocate/re-allocate a new cpumask.
 */
static int calloc_cpumask(struct bpf_cpumask **p_cpumask)
{
	struct bpf_cpumask *cpumask;

	cpumask = bpf_cpumask_create();
	if (!cpumask)
		return -ENOMEM;

	cpumask = bpf_kptr_xchg(p_cpumask, cpumask);
	if (cpumask)
		bpf_cpumask_release(cpumask);

	return 0;
}

/*
 * Return a CPU context.
 */
static __always_inline struct cpu_ctx *try_lookup_cpu_ctx(s32 cpu)
{
	const u32 idx = 0;
	return bpf_map_lookup_percpu_elem(&cpu_ctx_stor, &idx, cpu);
}

static __always_inline int init_cpumask(struct bpf_cpumask **cpumask)
{
	struct bpf_cpumask *mask;
	int err = 0;

	/*
   * Do nothing if the mask is already initialized.
   */
	mask = *cpumask;
	if (mask)
		return 0;
	/*
   * Create the CPU mask.
   */
	err = calloc_cpumask(cpumask);
	if (!err)
		mask = *cpumask;
	if (!mask)
		err = -ENOMEM;

	return err;
}

SEC("syscall")
int enable_sibling_cpu(struct domain_arg *input)
{
	struct cpu_ctx *cctx;
	struct bpf_cpumask *mask, **pmask;
	int err = 0;

	cctx = try_lookup_cpu_ctx(input->cpu_id);
	if (!cctx)
		return -ENOENT;

	/* Make sure the target CPU mask is initialized */
	switch (input->lvl_id) {
	case 2:
		pmask = &cctx->l2_cpumask;
		break;
	case 3:
		pmask = &cctx->llc_cpumask;
		break;
	default:
		return -EINVAL;
	}
	err = init_cpumask(pmask);
	if (err)
		return err;

	bpf_rcu_read_lock();
	mask = *pmask;
	if (mask)
		bpf_cpumask_set_cpu(input->sibling_cpu_id, mask);
	bpf_rcu_read_unlock();

	return err;
}

SEC(".struct_ops.link")
struct sched_ext_ops scx_arcus = {
	.flags = SCX_OPS_ENQ_EXITING,
	.timeout_ms = 10000U,
	.name = "arcus",
};
