/*
 * pthreads on Windows compatibility layer implementation
 */

#include <stdlib.h>
#include "pthread_fixes.h"

/* Windows-specific thread start wrapper - called by Windows thread API */
unsigned __stdcall win32_thread_start(void *arg) {
    /* arg is a pointer to thread_args struct */
    thread_args *args = (thread_args *)arg;
    pthread_start_routine func = args->func;
    void *param = args->arg;
    free(args);

    func(param);
    return 0;
}
