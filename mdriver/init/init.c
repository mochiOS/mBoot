// SPDX-License-Identifier: Apache-2.0

#include "syscall.h"

struct kernel_timespec {
    long seconds;
    long nanoseconds;
};

static void write_message(long descriptor, const char *message, unsigned long length)
{
    syscall5(SYS_WRITE, descriptor, (long)message, (long)length, 0, 0);
}

static long mount_filesystem(const char *source, const char *target, const char *type)
{
    return syscall5(SYS_MOUNT, (long)source, (long)target, (long)type, 0, 0);
}

/* Only the explicit RAM-boot profile exposes this root-writable endpoint.
 * Existing physical-device boots carry neither it nor the optional payload.
 * Linux validates the real disk's primary/backup GPT before publication.
 */
static int prepare_boot_disk(void)
{
    static unsigned char buffer[4096];
    long ready = open_output("/sys/kernel/mboot_boot_disk_ready");
    long source = open_input("/usr/share/mdriver/boot-disk.img");
    long target = -1;
    int result = -1;

    if (ready == -2 && source == -2)
        return 0;
    if (ready < 0 || source < 0)
        goto out;
    target = open_output("/dev/ram0");
    if (target < 0)
        goto out;
    for (;;) {
        long length = syscall5(SYS_READ, source, (long)buffer, sizeof(buffer), 0, 0);
        long offset = 0;

        if (length == -4)
            continue;
        if (length < 0)
            goto out;
        if (!length)
            break;
        while (offset < length) {
            long done = syscall5(SYS_WRITE, target, (long)(buffer + offset),
                                 length - offset, 0, 0);
            if (done == -4)
                continue;
            if (done <= 0)
                goto out;
            offset += done;
        }
    }
    if (syscall5(SYS_FSYNC, target, 0, 0, 0, 0) < 0)
        goto out;
    if (syscall5(SYS_WRITE, ready, (long)"1", 1, 0, 0) != 1)
        goto out;
    result = 0;
out:
    if (target >= 0)
        syscall5(SYS_CLOSE, target, 0, 0, 0, 0);
    if (source >= 0)
        syscall5(SYS_CLOSE, source, 0, 0, 0, 0);
    if (ready >= 0)
        syscall5(SYS_CLOSE, ready, 0, 0, 0, 0);
    return result;
}

/* The read test stores a three-digit block number at the end of every page.
 * Bypass the page cache, including the sector read during namespace discovery.
 */
static int read_isolated_blocks(unsigned char disk)
{
    static unsigned char page[4096] __attribute__((aligned(4096)));
    const long direct = 040000;
    long source = syscall5(SYS_OPEN, (long)"/dev/nvme0n1", direct, 0, 0, 0);
    int result = -1;

    if (source < 0)
        return -1;

    for (unsigned int block = 0; block < 256; block++) {
        long length = syscall5(SYS_READ, source, (long)page, sizeof(page), 0, 0);

        if (length != sizeof(page)
            || (disk && page[4092] != disk)
            || page[4093] != '0' + block / 100
            || page[4094] != '0' + block / 10 % 10
            || page[4095] != '0' + block % 10)
            goto out;
    }
    result = 0;
out:
    syscall5(SYS_CLOSE, source, 0, 0, 0, 0);
    return result;
}

/* 先頭セクターで指定された読み取りを終えてから、通知方法を決める。 */
static int isolated_completion(const unsigned char *command)
{
    if (command[0] != 'R')
        return command[0] == 'L';

    if (command[1] != 'L' && command[1] != 'W')
        return read_isolated_blocks(0);

    /* 2 台の試験では各ブロックにディスク識別子と連番を記録する。 */
    if (!command[2] || read_isolated_blocks(command[2]) < 0)
        return -1;

    /* もう一台の返却後もこの VM は機器を保持し、期限による停止を待つ。 */
    if (command[1] == 'W') {
        for (;;)
            syscall5(SYS_PAUSE, 0, 0, 0, 0, 0);
    }
    return 1;
}

/* 機器の準備完了を通知する前に、VM 内だけで起動ログを採取する。 */
static int collect_boot_log(void)
{
#ifdef MDRIVER_SIGNED_LOG
    static char *const argv[] = { "/usr/libexec/mdriver-log", "--snapshot", 0 };
    static char *const envp[] = { 0 };
    long child = fork_process();
    int status = -1;
    long result;

    if (child < 0)
        return -1;
    if (!child) {
        syscall5(SYS_EXECVE, (long)argv[0], (long)argv, (long)envp, 0, 0);
        syscall5(SYS_EXIT, 127, 0, 0, 0, 0);
        for (;;)
            ;
    }
    do {
        result = syscall5(SYS_WAIT4, child, (long)&status, 0, 0, 0);
    } while (result == -4);
    return result == child && status == 0 ? 0 : -1;
#else
    return 0;
#endif
}

/* The isolated QEMU namespace is disposable and contains a known first sector. */
static int prepare_isolated_nvme(void)
{
    static const struct kernel_timespec delay = { .nanoseconds = 10000000 };
    unsigned char sector[512];
    static const char signature[] = "mochiOS isolated NVMe test\n";
    long ready = open_output("/sys/kernel/mboot_nvme_ready");
    int result = -1;

    if (ready == -2)
        return 0;
    if (ready < 0)
        return -1;

    if (collect_boot_log() < 0) {
        syscall5(SYS_CLOSE, ready, 0, 0, 0, 0);
        return -1;
    }

    /* Namespace discovery runs asynchronously after the controller binds. */
    for (unsigned int attempt = 0; attempt < 1000; attempt++) {
        long source = open_input("/dev/nvme0n1");

        if (source == -2) {
            syscall5(SYS_NANOSLEEP, (long)&delay, 0, 0, 0, 0);
            continue;
        }
        if (source < 0)
            break;

        if (syscall5(SYS_READ, source, (long)sector, sizeof(sector), 0, 0) == sizeof(sector)) {
            unsigned int i = 0;

            while (i < sizeof(signature) - 1 && sector[i] == signature[i])
                i++;
            if (i != sizeof(signature) - 1) {
                /* Withhold acknowledgement without panicking PID 1. The
                 * host must revoke the device without guest cooperation. */
                for (;;)
                    syscall5(SYS_PAUSE, 0, 0, 0, 0, 0);
            }
            int release = isolated_completion(sector + sizeof(signature) - 1);
            syscall5(SYS_CLOSE, source, 0, 0, 0, 0);
            if (release < 0)
                break;

            const char *command = release ? "release" : "1";
            long length = release ? sizeof("release") - 1 : 1;
            if (syscall5(SYS_WRITE, ready, (long)command, length, 0, 0) == length)
                result = 1;
            break;
        }
        syscall5(SYS_CLOSE, source, 0, 0, 0, 0);
        break;
    }
    syscall5(SYS_CLOSE, ready, 0, 0, 0, 0);
    return result;
}

/* 非同期のドライバー登録を待つ。失敗時に通常の機器サービスへ移行しない。 */
static int prepare_isolated_device(const char *path, int collect)
{
    static const struct kernel_timespec delay = { .nanoseconds = 10000000 };
    long ready = open_output(path);
    long result = -1;

    if (ready == -2)
        return 0;
    if (ready < 0)
        return -1;

    if (collect && collect_boot_log() < 0) {
        syscall5(SYS_CLOSE, ready, 0, 0, 0, 0);
        return -1;
    }

    for (unsigned int attempt = 0; attempt < 500; attempt++) {
        result = syscall5(SYS_WRITE, ready, (long)"1", 1, 0, 0);
        if (result != -11)
            break;
        syscall5(SYS_NANOSLEEP, (long)&delay, 0, 0, 0, 0);
    }
    syscall5(SYS_CLOSE, ready, 0, 0, 0, 0);
    return result == 1 ? 1 : -1;
}

static int prepare_protected_block(void)
{
    unsigned char sector[512];
    long ready = open_output("/sys/kernel/mboot_block_ready");
    long source;
    int result = -1;

    if (ready == -2)
        return 0;
    if (ready < 0)
        return -1;

    source = open_input("/dev/mboot0");
    if (source >= 0) {
        if (syscall5(SYS_READ, source, (long)sector, sizeof(sector), 0, 0) == sizeof(sector) &&
            syscall5(SYS_WRITE, ready, (long)sector, sizeof(sector), 0, 0) == sizeof(sector))
            result = 1;
        syscall5(SYS_CLOSE, source, 0, 0, 0, 0);
    }
    syscall5(SYS_CLOSE, ready, 0, 0, 0, 0);
    return result;
}

__attribute__((noreturn)) static void supervise_gpu(void)
{
    static char *const argv[] = { "/usr/bin/mdriver-gpu", 0 };
    static char *const envp[] = {
        "EGL_PLATFORM=gbm",
        "LIBGL_DRIVERS_PATH=/usr/lib/dri",
        "MDRIVER_GPU_TIMING=1",
        0,
    };
    static const struct kernel_timespec retry_delay = {
        .seconds = 2,
        .nanoseconds = 0,
    };

    for (;;) {
        long child = fork_process();
        if (child == 0) {
            syscall5(SYS_EXECVE, (long)argv[0], (long)argv, (long)envp, 0, 0);
            syscall5(SYS_EXIT, 127, 0, 0, 0, 0);
            for (;;)
                ;
        }
        if (child > 0)
            syscall5(SYS_WAIT4, child, 0, 0, 0, 0);
        syscall5(SYS_NANOSLEEP, (long)&retry_delay, 0, 0, 0, 0);
    }
}

static void start_device_services(void)
{
    if (fork_process() == 0) {
        static char *const argv[] = { "/usr/bin/mdriver-log", 0 };
        static char *const envp[] = { 0 };
        syscall5(SYS_EXECVE, (long)argv[0], (long)argv, (long)envp, 0, 0);
        syscall5(SYS_EXIT, 127, 0, 0, 0, 0);
        for (;;)
            ;
    }
    if (fork_process() == 0)
        supervise_gpu();
}

__attribute__((noreturn)) void _start(void)
{
    static const char starting[] = "mDriver starting\n";
    static const char ready[] = "mDriver OK\n";
    long log;
    int isolated;

    mount_filesystem("devtmpfs", "/dev", "devtmpfs");
    log = open_output("/dev/kmsg");
    if (log < 0)
        log = open_output("/dev/console");
    if (log < 0)
        log = 1;

    write_message(log, starting, sizeof(starting) - 1);
    /* Renderer and relay diagnostics must enter the same retained kernel log. */
    duplicate_output(log, 1);
    duplicate_output(log, 2);
    mount_filesystem("proc", "/proc", "proc");
    if (mount_filesystem("sysfs", "/sys", "sysfs") < 0) {
        static const char error[] = "mDriver: cannot mount sysfs\n";
        write_message(log, error, sizeof(error) - 1);
    }

    isolated = prepare_isolated_device("/sys/kernel/mboot_display_ready", 1);
    if (!isolated)
        isolated = prepare_isolated_device("/sys/kernel/mboot_input_ready", 0);
    if (!isolated)
        isolated = prepare_protected_block();
    if (!isolated)
        isolated = prepare_isolated_nvme();
    if (isolated < 0) {
        static const char error[] = "mDriver: isolated device initialization failed\n";
        write_message(log, error, sizeof(error) - 1);
        syscall5(SYS_EXIT, 1, 0, 0, 0, 0);
        for (;;)
            ;
    }

    if (!isolated && prepare_boot_disk()) {
        static const char error[] = "mDriver: boot RAM disk initialization failed\n";
        write_message(log, error, sizeof(error) - 1);
        syscall5(SYS_EXIT, 1, 0, 0, 0, 0);
        for (;;)
            ;
    }

    if (!isolated)
        start_device_services();

    write_message(log, ready, sizeof(ready) - 1);

    for (;;)
        syscall5(SYS_PAUSE, 0, 0, 0, 0, 0);
}
