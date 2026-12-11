/*
 * pthreads on Windows compatibility layer
 * Minimal implementation for gpg-vanity
 * All functions are inline to avoid linking issues
 */

#ifndef PTHREAD_FIXES_H
#define PTHREAD_FIXES_H

#ifdef _WIN32

#include <windows.h>
#include <process.h>
#include <stdlib.h>

/* pthread mutex */
typedef CRITICAL_SECTION pthread_mutex_t;
#define PTHREAD_MUTEX_INITIALIZER {0}

static inline int pthread_mutex_init(pthread_mutex_t *mutex, void *attr) {
    (void)attr;
    InitializeCriticalSection(mutex);
    return 0;
}

static inline int pthread_mutex_destroy(pthread_mutex_t *mutex) {
    DeleteCriticalSection(mutex);
    return 0;
}

static inline int pthread_mutex_lock(pthread_mutex_t *mutex) {
    EnterCriticalSection(mutex);
    return 0;
}

static inline int pthread_mutex_unlock(pthread_mutex_t *mutex) {
    LeaveCriticalSection(mutex);
    return 0;
}

/* pthread attributes */
typedef struct pthread_attr_s {
    unsigned stack_size;
} pthread_attr_t;

static inline int pthread_attr_init(pthread_attr_t *attr) { (void)attr; return 0; }
static inline int pthread_attr_destroy(pthread_attr_t *attr) { (void)attr; return 0; }

/* pthread thread */
typedef struct {
    HANDLE handle;
    unsigned id;
} pthread_t;

/* Thread function type */
typedef void *(*pthread_start_routine)(void *);

/* Helper struct for thread creation */
typedef struct {
    pthread_start_routine func;
    void *arg;
} thread_args;

/* Windows thread start wrapper - must be static inline to be visible */
static inline unsigned __stdcall win32_thread_start(void *arg) {
    thread_args *args = (thread_args *)arg;
    pthread_start_routine func = args->func;
    void *param = args->arg;
    free(args);
    func(param);
    return 0;
}

/* Thread creation with inline wrapper */
static inline int pthread_create(pthread_t *thread, const void *attr,
                                  pthread_start_routine func, void *arg) {
    (void)attr;

    thread_args *args = (thread_args *)malloc(sizeof(thread_args));
    if (!args) return -1;

    args->func = func;
    args->arg = arg;

    /* Use _beginthreadex for proper C runtime support */
    HANDLE h = (HANDLE)_beginthreadex(NULL, 0,
        (unsigned(__stdcall *)(void *))win32_thread_start, args, 0, &thread->id);

    if (!h) {
        free(args);
        return -1;
    }

    thread->handle = h;
    return 0;
}

/* Thread join */
static inline int pthread_join(pthread_t thread, void **retval) {
    (void)retval;
    WaitForSingleObject(thread.handle, INFINITE);
    CloseHandle(thread.handle);
    return 0;
}

/* Thread exit */
static inline void pthread_exit(void *retval) {
    (void)retval;
    _endthreadex(0);
}

#endif /* _WIN32 */

#endif /* PTHREAD_FIXES_H */
