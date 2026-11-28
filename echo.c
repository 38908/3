#include <arpa/inet.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include "crypt.h"

int main(int argc, char **argv)
{
    struct sockaddr_in server = {
        .sin_family = AF_INET,
        .sin_port = htons(49321)
    };
    unsigned char packet[PACKET_SIZE + 1];
    unsigned char audio[BLOCK_SIZE];
    unsigned char reply[PACKET_SIZE];
    struct timespec now;
    int fd;

    if (argc != 2 || inet_pton(AF_INET, argv[1], &server.sin_addr) != 1)
        return 1;

    if (clock_gettime(CLOCK_REALTIME, &now))
        return 1;
    transmit_sequence = (uint64_t)now.tv_sec * 1000000000ULL + now.tv_nsec;

    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        return 1;

    if (connect(fd, (struct sockaddr *)&server, sizeof server)) {
        close(fd);
        return 1;
    }

    for (;;) {
        ssize_t n = recv(fd, packet, sizeof packet, 0);

        if (n < 0) {
            if (errno == EINTR)
                continue;
            break;
        }

        if (n != PACKET_SIZE || unseal(key, packet, (int)n, audio))
            continue;

        if (seal(key + 64, audio, reply) ||
            send(fd, reply, sizeof reply, 0) != (ssize_t)sizeof reply)
            break;
    }

    close(fd);
    return 1;
}
