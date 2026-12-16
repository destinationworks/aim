// Use the SDK definition of the socket_info union. libc does not expose it
// on Darwin, and fixed offsets depend on the system ABI.
#include <arpa/inet.h>
#include <libproc.h>
#include <sys/proc_info.h>

int aim_loopback_listener(int pid, int fd, uint16_t port) {
    struct socket_fdinfo socket = {0};
    if (proc_pidfdinfo(pid, fd, PROC_PIDFDSOCKETINFO, &socket, sizeof(socket))
        != (int)sizeof(socket)) {
        return 0;
    }
    const struct socket_info *info = &socket.psi;
    if (info->soi_kind != SOCKINFO_TCP || info->soi_family != AF_INET ||
        info->soi_protocol != IPPROTO_TCP) {
        return 0;
    }
    const struct tcp_sockinfo *tcp = &info->soi_proto.pri_tcp;
    const struct in_sockinfo *addr = &tcp->tcpsi_ini;
    return tcp->tcpsi_state == TSI_S_LISTEN &&
           ntohs((uint16_t)addr->insi_lport) == port &&
           ntohl(addr->insi_laddr.ina_46.i46a_addr4.s_addr) == INADDR_LOOPBACK;
}
