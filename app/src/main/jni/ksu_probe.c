#include <jni.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#ifndef __NR_reboot
#error "reboot syscall number is unavailable for this ABI"
#endif

/* KSU_INSTALL_MAGIC1 / KSU_INSTALL_MAGIC2 from uapi/supercall.h */
#define KSU_INSTALL_MAGIC1 0xDEADBEEF
#define KSU_INSTALL_MAGIC2 0xCAFEBABE
#define SIGNAL_BASE (-1000)

/*
 * Android 16's app seccomp policy traps reboot(2) with SIGSYS instead of
 * returning EPERM, so the probe must run in a forked child: the child dies,
 * the scanner does not. A KernelSU kernel answers with a driver fd instead.
 */
static int supercall_in_child(void) {
    int pipefd[2];
    if (pipe(pipefd) != 0) {
        return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return -1;
    }

    if (pid == 0) {
        close(pipefd[0]);
        volatile int fd_out = -1;
        errno = 0;
        (void)syscall(__NR_reboot, (unsigned int)KSU_INSTALL_MAGIC1,
                      (unsigned int)KSU_INSTALL_MAGIC2, 0u, (void *)&fd_out);
        int code = fd_out >= 0 ? fd_out : (errno > 0 ? -errno : -1);
        if (fd_out >= 0) {
            close(fd_out);
        }
        ssize_t written = write(pipefd[1], &code, sizeof(code));
        (void)written;
        _exit(0);
    }

    close(pipefd[1]);
    struct pollfd pfd;
    pfd.fd = pipefd[0];
    pfd.events = POLLIN;
    pfd.revents = 0;

    int code = -1;
    int ready = poll(&pfd, 1, 2000);
    if (ready > 0) {
        ssize_t read_bytes = read(pipefd[0], &code, sizeof(code));
        if (read_bytes != (ssize_t)sizeof(code)) {
            code = -1;
        }
    }
    close(pipefd[0]);

    int status = 0;
    if (ready <= 0) {
        kill(pid, SIGKILL);
    }
    waitpid(pid, &status, 0);

    if (ready <= 0) {
        return -1;
    }
    if (WIFSIGNALED(status)) {
        return SIGNAL_BASE - WTERMSIG(status);
    }
    return code;
}

JNIEXPORT jint JNICALL
Java_dev_rootdetector_probe_KsuProbe_nativeSupercallFd(JNIEnv *env, jobject thiz) {
    (void)env;
    (void)thiz;
    return supercall_in_child();
}
