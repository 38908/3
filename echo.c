#include <arpa/inet.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

int main(int argc, char **argv)
{
    struct sockaddr_in peer = {
        .sin_family = AF_INET,
        .sin_port = htons(49321)
    };
    unsigned char packet[65507];

    if (argc != 2 || inet_pton(AF_INET, argv[1], &peer.sin_addr) != 1) {
        fprintf(stderr, "Usage: %s <peer IPv4 address>\n", argv[0]);
        return 1;
    }

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0 || connect(fd, (struct sockaddr *)&peer, sizeof peer) < 0) {
        perror("socket/connect");
        if (fd >= 0) close(fd);
        return 1;
    }

    for (;;) {
        ssize_t n = recv(fd, packet, sizeof packet, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            perror("recv");
            break;
        }

        ssize_t sent = send(fd, packet, (size_t)n, 0);
        if (sent != n) {
            perror("send");
            break;
        }
    }

    close(fd);
    return 1;
}
