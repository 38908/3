#include <arpa/inet.h>
#include <poll.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include <CommonCrypto/CommonCryptor.h>
#include <CommonCrypto/CommonHMAC.h>
#include "crypt.h"

#define IN_RATE 44100
#define OUT_RATE 48000

static int fd;
static FILE *received;
static atomic_int done;

static int crypt_aes(int encrypt, const unsigned char *key,
                     const unsigned char *iv, const unsigned char *in,
                     unsigned char *out)
{
    CCCryptorRef c = NULL;
    unsigned char extra[16];
    size_t n = 0, final = 0;

    CCCryptorStatus s = CCCryptorCreateWithMode(
        encrypt ? kCCEncrypt : kCCDecrypt, kCCModeCTR, kCCAlgorithmAES,
        ccNoPadding, iv, key, 32, NULL, 0, 0, kCCModeOptionCTR_BE, &c);

    if (s == kCCSuccess) s = CCCryptorUpdate(c, in, BLOCK_SIZE, out, BLOCK_SIZE, &n);
    if (s == kCCSuccess) s = CCCryptorFinal(c, extra, sizeof extra, &final);
    if (c) CCCryptorRelease(c);

    return s == kCCSuccess && n == BLOCK_SIZE && !final ? 0 : -1;
}

static int make_mac(const unsigned char *key, const unsigned char *packet,
                    unsigned char *tag)
{
    CCHmac(kCCHmacAlgSHA256, key, 32, packet,
           IV_SIZE + SEQ_SIZE + BLOCK_SIZE, tag);
    return 0;
}

static int16_t sample(const unsigned char *pcm, uint64_t frames, uint64_t out)
{
    uint64_t pos = out * IN_RATE, i = pos / OUT_RATE;
    uint32_t f = pos % OUT_RATE;
    uint64_t j = i + 1 < frames ? i + 1 : i;
    const unsigned char *a = pcm + i * 4, *b = pcm + j * 4;

    int32_t l1 = (int16_t)(a[0] | a[1] << 8);
    int32_t r1 = (int16_t)(a[2] | a[3] << 8);
    int32_t l2 = (int16_t)(b[0] | b[1] << 8);
    int32_t r2 = (int16_t)(b[2] | b[3] << 8);

    return (int16_t)(((l1 + r1) / 2) +
        (int64_t)(((l2 + r2) / 2) - ((l1 + r1) / 2)) * f / OUT_RATE);
}

static void *receive_audio(void *unused)
{
    struct pollfd p = { .fd = fd, .events = POLLIN };
    unsigned char packet[PACKET_SIZE], audio[BLOCK_SIZE];
    (void)unused;

    while (poll(&p, 1, 100) >= 0) {
        if (p.revents & POLLIN) {
            if (recv(fd, packet, sizeof packet, 0) == PACKET_SIZE &&
                !unseal(key, packet, PACKET_SIZE, audio))
                fwrite(audio, 1, sizeof audio, received);
        } else if (atomic_load(&done)) {
            break;
        }
    }
    return NULL;
}

int main(int argc, char **argv)
{
    struct sockaddr_in server = { .sin_family = AF_INET,
                                  .sin_port = htons(49321) };
    unsigned char *wav = NULL;
    FILE *in = NULL;
    pthread_t thread;
    int started = 0, result = 1;

    if (argc != 2 || inet_pton(AF_INET, argv[1], &server.sin_addr) != 1)
        return 2;

    in = fopen("anthem.wav", "rb");
    if (!in || fseek(in, 0, SEEK_END)) goto end;

    long size = ftell(in);
    if (size <= 44 || fseek(in, 0, SEEK_SET)) goto end;

    wav = malloc(size);
    if (!wav || fread(wav, 1, size, in) != (size_t)size) goto end;

    const unsigned char *pcm = wav + 44;
    uint64_t frames = (size - 44) / 4;
    uint64_t outputs = frames * OUT_RATE / IN_RATE;

    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0 || connect(fd, (struct sockaddr *)&server, sizeof server))
        goto end;

    struct timespec now, pause = { .tv_nsec = 10000000L };
    if (clock_gettime(CLOCK_REALTIME, &now)) goto end;
    transmit_sequence = (uint64_t)now.tv_sec * 1000000000ULL + now.tv_nsec;

    received = fopen("openbsd-audio.raw", "wb");
    if (!received || pthread_create(&thread, NULL, receive_audio, NULL))
        goto end;
    started = 1;

    for (uint64_t frame = 0; frame < outputs;) {
        unsigned char audio[BLOCK_SIZE] = {0}, packet[PACKET_SIZE];

        for (int i = 0; i < BLOCK_SIZE / 2 && frame < outputs; ++i) {
            uint16_t s = (uint16_t)sample(pcm, frames, frame++);
            audio[2 * i] = s;
            audio[2 * i + 1] = s >> 8;
        }

        if (seal(key + 64, audio, packet) ||
            send(fd, packet, sizeof packet, 0) != sizeof packet)
            goto end;

        nanosleep(&pause, NULL);
    }

    result = 0;

end:
    if (started) {
        atomic_store(&done, 1);
        pthread_join(thread, NULL);
    }
    if (received) fclose(received);
    if (in) fclose(in);
    if (fd > 0) close(fd);
    free(wav);
    return result;
}
