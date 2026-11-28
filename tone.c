#include <arpa/inet.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <CommonCrypto/CommonCryptor.h>
#include <CommonCrypto/CommonHMAC.h>
#include "crypt.h"

#define PREBUFFER_BLOCKS 20
#define PACKET_INTERVAL_NS 10000000L

static int crypt_aes(int encrypt, const unsigned char *key,
                     const unsigned char *iv, const unsigned char *input,
                     unsigned char *output)
{
    CCCryptorRef context = NULL;
    unsigned char extra[16];
    size_t written = 0, final = 0;

    CCCryptorStatus status =
        CCCryptorCreateWithMode(encrypt ? kCCEncrypt : kCCDecrypt,
            kCCModeCTR, kCCAlgorithmAES, ccNoPadding, iv, key, 32,
            NULL, 0, 0, kCCModeOptionCTR_BE, &context);

    if (status != kCCSuccess) {
        if (context)
            CCCryptorRelease(context);
        return -1;
    }

    status = CCCryptorUpdate(context, input, BLOCK_SIZE, output,
                             BLOCK_SIZE, &written);
    if (status == kCCSuccess)
        status = CCCryptorFinal(context, extra, sizeof extra, &final);

    CCCryptorRelease(context);
    return status == kCCSuccess && written == BLOCK_SIZE && final == 0
           ? 0 : -1;
}

static int make_mac(const unsigned char *key, const unsigned char *packet,
                    unsigned char *tag)
{
    CCHmac(kCCHmacAlgSHA256, key, 32, packet,
           IV_SIZE + SEQ_SIZE + BLOCK_SIZE, tag);
    return 0;
}

static void advance_deadline(struct timespec *deadline)
{
    deadline->tv_nsec += PACKET_INTERVAL_NS;
    if (deadline->tv_nsec >= 1000000000L) {
        ++deadline->tv_sec;
        deadline->tv_nsec -= 1000000000L;
    }
}

static int wait_until(const struct timespec *deadline)
{
    for (;;) {
        struct timespec now, remaining;

        if (clock_gettime(CLOCK_MONOTONIC, &now) < 0)
            return -1;

        remaining.tv_sec = deadline->tv_sec - now.tv_sec;
        remaining.tv_nsec = deadline->tv_nsec - now.tv_nsec;
        if (remaining.tv_nsec < 0) {
            --remaining.tv_sec;
            remaining.tv_nsec += 1000000000L;
        }

        if (remaining.tv_sec < 0 ||
            (remaining.tv_sec == 0 && remaining.tv_nsec == 0))
            return 0;

        if (nanosleep(&remaining, NULL) == 0)
            return 0;
        if (errno != EINTR)
            return -1;
    }
}

int main(int argc, char **argv)
{
    struct sockaddr_in server = {
        .sin_family = AF_INET,
        .sin_port = htons(49321)
    };
    FILE *pcm = NULL;
    int socket_fd = -1;
    int result = 1;
    unsigned long blocks_sent = 0;
    struct timespec next_send;

    if (argc != 2 || inet_pton(AF_INET, argv[1], &server.sin_addr) != 1) {
        fprintf(stderr, "usage: %s SERVER_IP\n", argv[0]);
        return 2;
    }

    pcm = fopen("audio.raw", "rb");
    if (!pcm) {
        perror("audio.raw");
        goto done;
    }

    socket_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (socket_fd < 0 || connect(socket_fd, (struct sockaddr *)&server,
                                 sizeof server) < 0) {
        perror("socket/connect");
        goto done;
    }

    struct timespec now;
    if (clock_gettime(CLOCK_REALTIME, &now) < 0) {
        perror("clock_gettime");
        goto done;
    }
    transmit_sequence =
        (uint64_t)now.tv_sec * 1000000000ULL + (uint64_t)now.tv_nsec;

    for (;;) {
        unsigned char audio[BLOCK_SIZE] = {0};
        unsigned char packet[PACKET_SIZE];
        size_t bytes = fread(audio, 1, sizeof audio, pcm);

        if (ferror(pcm)) {
            fprintf(stderr, "read audio.raw failed\n");
            goto done;
        }
        if (bytes == 0)
            break;
        if (bytes < sizeof audio)
            memset(audio + bytes, 0, sizeof audio - bytes);

        if (blocks_sent >= PREBUFFER_BLOCKS &&
            wait_until(&next_send) < 0) {
            perror("packet pacing");
            goto done;
        }

        if (seal(key + 64, audio, packet) != 0) {
            fprintf(stderr, "seal failed\n");
            goto done;
        }
        if (send(socket_fd, packet, sizeof packet, 0) !=
            (ssize_t)sizeof packet) {
            perror("send");
            goto done;
        }

        ++blocks_sent;
        if (blocks_sent == PREBUFFER_BLOCKS) {
            if (clock_gettime(CLOCK_MONOTONIC, &next_send) < 0) {
                perror("clock_gettime");
                goto done;
            }
            advance_deadline(&next_send);
        } else if (blocks_sent > PREBUFFER_BLOCKS) {
            advance_deadline(&next_send);
        }

        if (bytes < sizeof audio)
            break;
    }

    result = 0;

done:
    if (pcm)
        fclose(pcm);
    if (socket_fd >= 0)
        close(socket_fd);
    return result;
}
