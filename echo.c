#include <arpa/inet.h>
#include <errno.h>
#include <stdint.h>
#include <time.h>
#include <unistd.h>
#include <CommonCrypto/CommonCryptor.h>
#include <CommonCrypto/CommonHMAC.h>
#include "crypt.h"

static int crypt_aes(int encrypt, const unsigned char *key,
                     const unsigned char *iv, const unsigned char *input,
                     unsigned char *output)
{
    CCCryptorRef ctx = NULL;
    unsigned char extra[16];
    size_t written = 0, final = 0;

    CCCryptorStatus s = CCCryptorCreateWithMode(
        encrypt ? kCCEncrypt : kCCDecrypt, kCCModeCTR, kCCAlgorithmAES,
        ccNoPadding, iv, key, 32, NULL, 0, 0, kCCModeOptionCTR_BE, &ctx);

    if (s == kCCSuccess)
        s = CCCryptorUpdate(ctx, input, BLOCK_SIZE, output, BLOCK_SIZE,
                            &written);
    if (s == kCCSuccess)
        s = CCCryptorFinal(ctx, extra, sizeof extra, &final);
    if (ctx)
        CCCryptorRelease(ctx);

    return s == kCCSuccess && written == BLOCK_SIZE && final == 0 ? 0 : -1;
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
    unsigned char packet[PACKET_SIZE + 1];
    unsigned char audio[BLOCK_SIZE] = {0};
    int fd;

    if (argc != 2 || inet_pton(AF_INET, argv[1], &server.sin_addr) != 1)
        return 1;

    struct timespec now;
    if (clock_gettime(CLOCK_REALTIME, &now))
        return 1;
    transmit_sequence = (uint64_t)now.tv_sec * 1000000000ULL + now.tv_nsec;

    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        return 1;

    if (connect(fd, (struct sockaddr *)&server, sizeof server))
        goto fail;

    /* Send an initial block so the peer has a datagram to respond to. */
    if (seal(key + 64, audio, packet) ||
        send(fd, packet, PACKET_SIZE, 0) != PACKET_SIZE)
        goto fail;

    for (;;) {
        ssize_t n = recv(fd, packet, sizeof packet, 0);

        if (n < 0) {
            if (errno == EINTR)
                continue;
            goto fail;
        }

        if (n != PACKET_SIZE || unseal(key, packet, (int)n, audio))
            continue;

        if (seal(key + 64, audio, packet) ||
            send(fd, packet, PACKET_SIZE, 0) != PACKET_SIZE)
            goto fail;
    }

fail:
    close(fd);
    return 1;
}
