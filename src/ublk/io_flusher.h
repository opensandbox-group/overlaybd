/*
   Copyright The Overlaybd Authors

   Licensed under the Apache License, Version 2.0 (the "License");
   you may not use this file except in compliance with the License.
   You may obtain a copy of the License at

       http://www.apache.org/licenses/LICENSE-2.0

   Unless required by applicable law or agreed to in writing, software
   distributed under the License is distributed on an "AS IS" BASIS,
   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
   See the License for the specific language governing permissions and
   limitations under the License.
*/
#pragma once

#include <cstdio>

// Mark the calling thread as a kernel IO flusher via prctl(PR_SET_IO_FLUSHER, 1),
// setting PF_MEMALLOC_NOIO | PF_LOCAL_THROTTLE. Must be called before spawning
// worker threads or io_uring rings so Photon workers and kernel iou-wrk threads
// inherit the flag.
//
// Without this, a userspace block server sharing a memory cgroup or global
// dirty-page domain with a writer can deadlock in balance_dirty_pages: the
// kernel throttles the block server on dirty pages queued against the ublk
// device that only the block server itself can clean.
//
// Returns 0 on success, or -errno after logging a warning to err_stream (e.g.
// -EPERM without CAP_SYS_RESOURCE or -EINVAL on kernels older than 5.6).
int ublk_enable_io_flusher(const char *progname, FILE *err_stream = stderr);
