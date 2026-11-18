/* SPDX-License-Identifier: BSD-3-Clause */
/* Copyright (c) 2026, Unikraft GmbH and The Unikraft Authors. */

#include <uk/config.h>

#if CONFIG_LIBPOSIX_TTY_STDIO && CONFIG_LIBPOSIX_TTY_SERIAL
#include <errno.h>
#include <string.h>
#include <sys/ioctl.h>
#include <termios.h>
#include <uk/console.h>
#include <uk/init.h>
#include <uk/posix-fdtab.h>
#include <uk/posix-serialfile.h>
#include <uk/print.h>
#include <hyperlight/console.h>
#include <hyperlight/hcall.h>

#if CONFIG_LIBPOSIX_TTY_DEVFS
#include <uk/devfs.h>
#include <uk/errptr.h>
#include <uk/fs.h>
#endif

static struct uk_file streams[3];
static struct uk_file_ops stream_ops[3];
static const struct uk_file *serial[3];
static uk_file_refcnt refs[3] = {
	UK_FILE_REFCNT_INITIALIZER(refs[0]),
	UK_FILE_REFCNT_INITIALIZER(refs[1]),
	UK_FILE_REFCNT_INITIALIZER(refs[2]),
};
static struct uk_file_state states[3] = {
	UK_FILE_STATE_EVENTS_INITIALIZER(states[0], UKFD_POLLIN | UKFD_POLLOUT),
	UK_FILE_STATE_EVENTS_INITIALIZER(states[1], UKFD_POLLIN | UKFD_POLLOUT),
	UK_FILE_STATE_EVENTS_INITIALIZER(states[2], UKFD_POLLIN | UKFD_POLLOUT),
};
static int input_eof;

static int stream_stat(const struct uk_file *f, unsigned int mask,
		       struct uk_statx *stat)
{
	const struct uk_file *base = serial[f - streams];

	return base->ops->getstat(base, mask, stat);
}

static int stream_ctl(const struct uk_file *f, int fam, int req,
		      uintptr_t a, uintptr_t b, uintptr_t c)
{
	const struct uk_file *base = serial[f - streams];

	return base->ops->ctl(base, fam, req, a, b, c);
}

static ssize_t stream_write(const struct uk_file *f, const struct iovec *iov,
			    size_t count, size_t off, long flags __unused)
{
	ssize_t total = 0;
	int err = f == &streams[2];

	if (off)
		return -ESPIPE;
	for (size_t i = 0; i < count; i++) {
		ssize_t n;

		if (!iov[i].iov_base && iov[i].iov_len)
			return total ? total : -EFAULT;
		n = hyperlight_stdio_write(iov[i].iov_base, iov[i].iov_len, err);
		if (n < 0)
			return total ? total : n;
		total += n;
		if ((size_t)n < iov[i].iov_len)
			break;
	}
	return total;
}

static ssize_t stream_read(const struct uk_file *f, const struct iovec *iov,
			   size_t count, size_t off, long flags __unused)
{
	ssize_t total = 0;
	struct termios tc;
	int terminal, echo = 0;

	if (off)
		return -ESPIPE;
	if (input_eof || !uk_file_poll_immediate(f, UKFD_POLLIN))
		return 0;
	terminal = uk_console_is_terminal(f == &streams[2] ?
					 UK_CONSOLE_STREAM_ERR : UK_CONSOLE_STREAM_INOUT);
	if (terminal) {
		int rc = stream_ctl(f, UKFILE_CTL_IOCTL, TCGETS,
				    (uintptr_t)&tc, 0, 0);

		if (rc < 0)
			return rc;
		echo = tc.c_lflag & ECHO;
	}
	for (size_t i = 0; i < count; i++) {
		char *buf = iov[i].iov_base;
		int n, eot;

		if (!iov[i].iov_len)
			continue;
		if (!buf)
			return total ? total : -EFAULT;
		n = hl_call_read_stdin_async(buf, iov[i].iov_len);
		if (n < 0)
			return total ? total : n;
		eot = !n || buf[n - 1] == '\004';
		if (n && eot)
			n--;
		if (eot) {
#if CONFIG_LIBPOSIX_TTY_SERIAL_EOF_FINAL
			input_eof = 1;
#else
			uk_file_event_clear(f, UKFD_POLLIN);
#endif
		}
		if (n && terminal && buf[n - 1] == '\r')
			buf[n - 1] = '\n';
		total += n;
		if (n && echo) {
			ssize_t rc = hyperlight_stdio_write(buf, n, 0);

			if (rc < 0)
				return rc;
		}
		if (eot || (n && buf[n - 1] == '\n'))
			break;
	}
	return total;
}

/* Wrap the standard serial files after TTY setup, before application threads.
 * Keep their metadata/termios implementation, but own the I/O and its locks.
 * Kernel diagnostics continue to use the immediate console callbacks.
 */
static int hl_stdio_init(struct uk_init_ctx *ictx __unused)
{
	static const char *const names[] = { "stdin", "stdout", "stderr" };
	int rc = 0;

	for (int i = 0; i < 3; i++) {
		struct uk_ofile *old = uk_fdtab_get(i);
		const struct uk_file *base;
		int fd;

		if (!old) {
			rc = -EBADF;
			goto fail;
		}
		base = old->file;
		if (base != &uk_file_serial
#if CONFIG_LIBPOSIX_TTY_SERIAL_STDERR
		    && base != &uk_file_serial_err
#endif
		    ) {
			uk_ofile_release(old);
			continue;
		}
		serial[i] = base;
		stream_ops[i] = *base->ops;
		stream_ops[i].read = stream_read;
		stream_ops[i].write = stream_write;
		stream_ops[i].getstat = stream_stat;
		stream_ops[i].ctl = stream_ctl;
		streams[i] = *base;
		streams[i].ops = &stream_ops[i];
		streams[i].refcnt = &refs[i];
		streams[i].state = &states[i];
		fd = uk_fdtab_open_named(&streams[i], old->mode, names[i], strlen(names[i]));
		uk_ofile_release(old);
		if (fd < 0) {
			rc = fd;
			goto fail;
		}
		rc = uk_sys_dup2(fd, i);
		{
			int closed = uk_sys_close(fd);

			if (rc >= 0)
				rc = closed;
		}
		if (rc < 0)
			goto fail;
#if CONFIG_LIBPOSIX_TTY_DEVFS
		rc = uk_fs_unlinkat(uk_fs_devfs_root, names[i], strlen(names[i]), 0);
		if (rc < 0)
			goto fail;
		const struct uk_file *node = uk_fs_createat(uk_fs_devfs_root,
			names[i], strlen(names[i]), i ? 0222 : 0444, O_EXCL,
			(union uk_fs_create_target){ .file = &streams[i] });

		if (PTRISERR(node)) {
			rc = PTR2ERR(node);
			goto fail;
		}
#endif
	}
	return 0;
fail:
	uk_pr_err("hyperlight: cannot install async stdio: %d\n", rc);
	return rc;
}

uk_late_initcall(hl_stdio_init, 0x0);
#endif

#if CONFIG_LIBDEVFS && CONFIG_LIBPOSIX_FDTAB
#include <uk/alloc.h>
#include <uk/file/nops.h>
#include <uk/file/iovutil.h>
#include <uk/posix-fdtab.h>
#include <uk/thread.h>
#include <sys/stat.h>
#include <string.h>
#include <hyperlight/hcall.h>
#include <hyperlight/step.h>

#define HL_STDIO_CHUNK 4096UL
#define HL_STDIN_CAPACITY (64UL * 1024)
static const char hl_stdio_volume[] = "hyperlight-stdio";

struct hl_stdio {
	struct uk_file file;
	struct uk_file_state state;
	uk_file_refcnt ref;
	struct hl_async_wait *wait;
	__u64 execution;
	unsigned int stream;
	int error;
	int opened;
	struct hl_stdio *next;
	__u64 received;
	size_t head, queued;
	int eof;
	__u8 input[];
};

static struct hl_stdio *stdin_queues;

static __u32 stdio_u32(const __u8 *p)
{
	return (__u32)p[0] | ((__u32)p[1] << 8) |
		((__u32)p[2] << 16) | ((__u32)p[3] << 24);
}

static uk_pollevent stdio_events(__u32 events)
{
	if (events & EPOLLIN)
		events |= UKFD_POLLIN;
	if (events & EPOLLOUT)
		events |= UKFD_POLLOUT;
	return events;
}

static int stdio_call(struct hl_stdio *s, const char *name,
		      struct hl_param *params, int nparams,
		      __u8 *reply, __sz cap, __sz *len)
{
	struct uk_thread *current = uk_thread_current();
	__u64 previous = hl_thread_execution(current);
	int error;

	hl_thread_set_execution(current, s->execution);
	error = hl_hcall_vecbytes(name, params, nparams, reply, cap, len);
	hl_thread_set_execution(current, previous);
	if (error || !*len)
		return -EIO;
	if (reply[0] == 1)
		return *len == 5 ? -(int)stdio_u32(reply + 1) : -EPROTO;
	return 0;
}

static int stdin_sync(struct hl_stdio *s)
{
	struct hl_param p[3] = {
		{ .type = HL_PV_HLULONG, .u64_val = s->execution },
		{ .type = HL_PV_HLULONG, .u64_val = s->received },
		{ .type = HL_PV_HLULONG, .u64_val = s->queued }
	};
	__u8 reply[5];
	__sz len;
	int error = stdio_call(s, "CommandStdin", p, 3, reply,
			       sizeof(reply), &len);

	if (error)
		return error;
	if (len != 2 || reply[0] || reply[1] > 1)
		return -EPROTO;
	s->eof = reply[1];
	return 0;
}

static __u64 stdio_u64(const __u8 *p)
{
	return stdio_u32(p) | ((__u64)stdio_u32(p + 4) << 32);
}

int hl_stdio_checkpoint(const __u8 *data, __u64 len, int commit)
{
	__u32 records;

	if (len < 8 || stdio_u32(data) != 1)
		return -EPROTO;
	records = stdio_u32(data + 4);
	if (records > 1024)
		return -EINVAL;
	/* The caller validates both input batches before committing either. */
	{
		const __u8 *p = data + 8, *end = data + len;
		__u64 previous = 0;

		for (__u32 i = 0; i < records; i++) {
			struct hl_stdio *s;
			__u64 id, received;
			__u32 count, eof;

			if (end - p < 24)
				return -EPROTO;
			id = stdio_u64(p);
			received = stdio_u64(p + 8);
			count = stdio_u32(p + 16);
			eof = stdio_u32(p + 20);
			p += 24;
			if (id <= previous || eof > 1 || count > end - p ||
			    count > HL_STDIN_CAPACITY ||
			    received > __U64_MAX - count)
				return -EINVAL;
			previous = id;
			for (s = stdin_queues; s && s->execution != id;
			     s = s->next)
				;
			if (!s)
				return -ENOENT;
			if (s->received == received) {
				if (count > HL_STDIN_CAPACITY - s->queued ||
				    (s->eof && (count || !eof)))
					return -ENOBUFS;
				if (commit) {
					size_t tail = (s->head + s->queued) %
						      HL_STDIN_CAPACITY;
					size_t first = MIN(count,
							HL_STDIN_CAPACITY - tail);

					memcpy(s->input + tail, p, first);
					memcpy(s->input, p + first, count - first);
					s->queued += count;
					s->received += count;
					s->eof = eof;
				}
			} else if (s->received != received + count || s->eof != (int)eof) {
				return -EPROTO;
			}
			if (commit && (s->queued || s->eof))
				uk_file_event_set(&s->file, UKFD_POLLIN);
			p += count;
		}
		if (p != end)
			return -EPROTO;
	}
	return 0;
}

static void stdio_ready(void *arg, int error, const __u8 *reply, __u64 len)
{
	struct hl_stdio *s = arg;
	uk_pollevent events = UKFD_POLLIN | UKFD_POLLOUT | EPOLLERR;

	s->wait = NULL;
	if (!error && len == 5 && reply[0] == 0)
		events = stdio_events(stdio_u32(reply + 1));
	else if (error != EINTR)
		s->error = error ? error : EIO;
	uk_file_event_set(&s->file, events);
}

static uk_pollevent stdio_poll(const struct uk_file *f, uk_pollevent mask)
{
	struct hl_stdio *s = f->node;
	struct hl_param p = { .type = HL_PV_HLULONG, .u64_val = s->stream };
	struct uk_thread *current = uk_thread_current();
	__u64 previous = hl_thread_execution(current);
	__u8 reply[9];
	__sz len;
	int error;

	if (s->error)
		return mask & (EPOLLERR | EPOLLHUP);
	if (!s->stream && (s->queued || s->eof))
		return mask & (UKFD_POLLIN | (s->eof ? EPOLLHUP : 0));
	if (s->wait)
		return 0;
	error = stdio_call(s, "CommandPoll", &p, 1, reply, sizeof(reply), &len);
	if (!error && len == 5 && reply[0] == 0)
		return mask & stdio_events(stdio_u32(reply + 1));
	if (!error && len == 9 && reply[0] == 2) {
		__u64 id = stdio_u32(reply + 1) |
			((__u64)stdio_u32(reply + 5) << 32);

		hl_thread_set_execution(current, s->execution);
		error = hl_async_watch(id, stdio_ready, s, &s->wait);
		hl_thread_set_execution(current, previous);
		if (!error)
			return 0;
	}
	s->error = error ? -error : EPROTO;
	return mask & EPOLLERR;
}

static ssize_t stdio_read(const struct uk_file *f, const struct iovec *iov,
			  size_t iovcnt, size_t off, long flags __unused)
{
	struct hl_stdio *s = f->node;
	__u8 reply[HL_STDIO_CHUNK + 1];
	size_t count = MIN(uk_iov_len(iov, iovcnt), HL_STDIO_CHUNK);
	struct hl_param p = { .type = HL_PV_HLULONG, .u64_val = count };
	__sz len;
	size_t index = 0, pos = 0;
	int error;

	if (off)
		return -ESPIPE;
	if (!count)
		return 0;
	if (s->error)
		return s->error == ECANCELED ? 0 : -s->error;
	if (s->queued) {
		size_t first, copied;

		count = MIN(count, s->queued);
		first = MIN(count, HL_STDIN_CAPACITY - s->head);
		copied = uk_iov_scatter(iov, iovcnt,
				       (const char *)s->input + s->head,
				       first, &index, &pos);
		copied += uk_iov_scatter(iov, iovcnt, (const char *)s->input,
					count - first, &index, &pos);
		s->head = (s->head + copied) % HL_STDIN_CAPACITY;
		s->queued -= copied;
		error = stdin_sync(s);
		if (error)
			s->error = -error;
		return copied;
	}
	if (s->eof)
		return 0;
	error = stdio_call(s, "CommandRead", &p, 1, reply, sizeof(reply), &len);
	if (error)
		return error;
	if (reply[0] != 0 || len > count + 1)
		return -EPROTO;
	return uk_iov_scatter(iov, iovcnt, (const char *)reply + 1,
			      len - 1, &index, &pos);
}

static ssize_t stdio_write(const struct uk_file *f, const struct iovec *iov,
			   size_t iovcnt, size_t off, long flags __unused)
{
	struct hl_stdio *s = f->node;
	__u8 bytes[HL_STDIO_CHUNK], reply[5];
	size_t count = MIN(uk_iov_len(iov, iovcnt), HL_STDIO_CHUNK);
	size_t index = 0, pos = 0;
	struct hl_param p[2] = {
		{ .type = HL_PV_HLULONG, .u64_val = s->stream },
		{ .type = HL_PV_HLVECBYTES,
		  .vec = { .ptr = iovcnt == 1 ? iov[0].iov_base : bytes,
			   .len = count } }
	};
	__sz len;
	int error;

	if (off)
		return -ESPIPE;
	if (!count)
		return 0;
	if (s->error)
		return s->error == ECANCELED ? -EPIPE : -s->error;
	if (iovcnt != 1)
		uk_iov_gather((char *)bytes, iov, iovcnt, count, &index, &pos);
	error = stdio_call(s, "CommandWrite", p, 2, reply, sizeof(reply), &len);
	if (error)
		return error;
	return len == 1 && reply[0] == 0 ? (ssize_t)count : -EPROTO;
}

static int stdio_stat(const struct uk_file *f, unsigned int mask __unused,
		      struct uk_statx *stat)
{
	stat->stx_mask = UK_STATX_TYPE | UK_STATX_MODE | UK_STATX_INO;
	stat->stx_blksize = HL_STDIO_CHUNK;
	stat->stx_mode = S_IFIFO | 0600;
	stat->stx_ino = (uintptr_t)f;
	return 0;
}

static const struct uk_file_ops stdio_read_ops = {
	.read = stdio_read, .write = uk_file_nop_write,
	.mem = uk_file_nop_mem, .getstat = stdio_stat,
	.setstat = uk_file_nop_setstat, .ctl = uk_file_nop_ctl
};

static const struct uk_file_ops stdio_write_ops = {
	.read = uk_file_nop_read, .write = stdio_write,
	.mem = uk_file_nop_mem, .getstat = stdio_stat,
	.setstat = uk_file_nop_setstat, .ctl = uk_file_nop_ctl
};

static void stdio_release(const struct uk_file *f, int what)
{
	struct hl_stdio *s = f->node;

	if (what & UK_FILE_RELEASE_RES) {
		if (!s->stream && s->opened) {
			struct hl_stdio **link = &stdin_queues;

			while (*link && *link != s)
				link = &(*link)->next;
			UK_ASSERT(*link == s);
			*link = s->next;
		}
		if (s->wait)
			hl_async_unwatch(s->wait);
		if (s->opened)
			hl_execution_close(s->execution, s->stream);
	}
	if (what & UK_FILE_RELEASE_OBJ)
		uk_free(uk_alloc_get_default(), s);
}

int hl_stdio_open(unsigned int stream)
{
	struct hl_stdio *s;
	int fd;

	if (!stream)
		for (s = stdin_queues; s; s = s->next)
			if (s->execution ==
			    hl_thread_execution(uk_thread_current()))
				return uk_fdtab_open(&s->file, O_RDONLY |
					O_CLOEXEC | UKFD_O_NOSEEK);
	s = uk_calloc(uk_alloc_get_default(), 1,
		     sizeof(*s) + (stream ? 0 : HL_STDIN_CAPACITY));
	if (!s)
		return -ENOMEM;
	s->stream = stream;
	s->execution = hl_thread_execution(uk_thread_current());
	s->state = UK_FILE_POLLED_STATE_INIT_VALUE(s->state, stdio_poll);
	s->ref = UK_FILE_REFCNT_INIT_VALUE(s->ref);
	s->file = (struct uk_file) {
		.vol = hl_stdio_volume, .node = s, .refcnt = &s->ref,
		.state = &s->state,
		.ops = stream ? &stdio_write_ops : &stdio_read_ops,
		._release = stdio_release
	};
	fd = uk_fdtab_open(&s->file, (stream ? O_WRONLY : O_RDONLY) |
				   O_CLOEXEC | UKFD_O_NOSEEK);
	if (fd >= 0) {
		s->opened = 1;
		if (!stream) {
			s->next = stdin_queues;
			stdin_queues = s;
		}
	}
	uk_file_release(&s->file);
	return fd;
}
#endif
