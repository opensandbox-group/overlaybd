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
#include "io_flusher.h"

#include <cerrno>
#include <cstdio>
#include <cstring>

#include <sys/prctl.h>

#ifndef PR_SET_IO_FLUSHER
#define PR_SET_IO_FLUSHER 57
#endif

int ublk_enable_io_flusher(const char *progname, FILE *err_stream) {
    if (prctl(PR_SET_IO_FLUSHER, 1UL, 0UL, 0UL, 0UL) == 0)
        return 0;
    int err = errno;
    if (err_stream != nullptr) {
        fprintf(err_stream,
                "%s: prctl(PR_SET_IO_FLUSHER) failed: %s "
                "(continuing without IO flusher protection)\n",
                progname != nullptr ? progname : "overlaybd-ublk", strerror(err));
    }
    return -err;
}
