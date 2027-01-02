// SPDX-License-Identifier: Apache-2.0
#include <fcntl.h>
#include <sys/mount.h>
#include <unistd.h>

int main(void)
{
    static const char notice[] = "<5>mochiOS Linux application init started\n";
    if (getpid() != 1 || mount("devtmpfs", "/dev", "devtmpfs", MS_NOSUID | MS_NOEXEC, NULL))
        return 1;
    int log = open("/dev/kmsg", O_WRONLY | O_CLOEXEC);
    if (log < 0 || write(log, notice, sizeof(notice) - 1) != sizeof(notice) - 1)
        return 1;
    close(log);
    for (;;)
        pause();
}
