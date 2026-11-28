#include <arpa/inet.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <CommonCrypto/CommonCryptor.h>
#include <CommonCrypto/CommonHMAC.h>
#include "crypt.h"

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

int main(int argc, char **argv)
{
    struct sockaddr_in server = {
        .sin_family = AF_INET,
        .sin_port = htons(49321)
    };

    if (argc != 2 || inet_pton(AF_INET, argv[1], &server.sin_addr) != 1) {
        fprintf(stderr, "usage: %s SERVER_IP\n", argv[0]);
        return 2;
    }

    int socket_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (socket_fd < 0) {
        perror("socket");
        return 1;
    }
    if (connect(socket_fd, (struct sockaddr *)&server, sizeof server) < 0) {
        perror("connect");
        close(socket_fd);
        return 1;
    }

    for (int block = 0; block < 500; ++block) {
        unsigned char audio[BLOCK_SIZE], packet[PACKET_SIZE];

        for (int i = 0; i < BLOCK_SIZE / 2; ++i) {
            long sample_index = (long)block * (BLOCK_SIZE / 2) + i;
            double phase = 2.0 * 3.141592653589793 * 440.0 *
                           sample_index / 48000.0;
            uint16_t sample = (uint16_t)(int16_t)(12000.0 * sin(phase));

            audio[2 * i] = (unsigned char)sample;
            audio[2 * i + 1] = (unsigned char)(sample >> 8);
        }

        if (seal(key + 64, audio, packet) != 0) {
            fprintf(stderr, "seal failed\n");
            close(socket_fd);
            return 1;
        }
        if (send(socket_fd, packet, sizeof packet, 0) != sizeof packet) {
            perror("send");
            close(socket_fd);
            return 1;
        }

        struct timespec interval = { .tv_nsec = 10000000 };
        nanosleep(&interval, NULL);
    }

    close(socket_fd);
    return 0;
}
