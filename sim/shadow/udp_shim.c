/*
 * Fills two gaps in Shadow 3.3's UDP sockets that iroh's QUIC socket layer
 * (noq-udp) needs, for the DHT eclipse scenario only (eclipse.sh preloads
 * it into each love-dhtnode):
 *
 * - Shadow has no recvmmsg(2), so it is served here one message at a time
 *   with recvmsg(2).
 * - Shadow refuses IP_PKTINFO with ENOPROTOOPT, which noq-udp treats as
 *   fatal on IPv4. It is accepted here: without the control message noq-udp
 *   only loses each datagram's local address, which a host with one address
 *   does not need.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <netinet/in.h>
#include <sys/socket.h>

int setsockopt(int fd, int level, int name, const void *value, socklen_t len) {
    static int (*real)(int, int, int, const void *, socklen_t);
    if (!real) {
        real = (int (*)(int, int, int, const void *, socklen_t))dlsym(RTLD_NEXT, "setsockopt");
    }
    int rc = real(fd, level, name, value, len);
    if (rc != 0 && errno == ENOPROTOOPT && level == IPPROTO_IP && name == IP_PKTINFO) {
        return 0;
    }
    return rc;
}

int recvmmsg(int fd, struct mmsghdr *msgs, unsigned int n, int flags, struct timespec *timeout) {
    (void)timeout;
    if (n == 0) {
        return 0;
    }
    ssize_t got = recvmsg(fd, &msgs[0].msg_hdr, flags & ~MSG_WAITFORONE);
    if (got < 0) {
        return -1;
    }
    msgs[0].msg_len = (unsigned int)got;
    return 1;
}
